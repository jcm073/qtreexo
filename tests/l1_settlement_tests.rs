use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use bitcoin::hashes::Hash;
use bitcoin::{
    Amount, BlockHash, Sequence, Transaction as BtcTransaction, TxOut as BtcTxOut, Txid,
    locktime::absolute, transaction,
};
use blockchain::adapters::bitcoin_taproot::L1OutputMode;
use blockchain::adapters::bitcoin_taproot::{
    ANCHOR_DUST_SATS, BitcoinNetwork, L1FundingUtxo, TaprootKeypair, TaprootVault,
    build_and_sign_anchor_tx, build_and_sign_cooperative_pegout_tx, build_and_sign_forced_exit_tx,
    build_pegin_op_return_script, parse_bitcoin_address_script, verify_taproot_anchor_tx,
    verify_taproot_forced_exit_spend, verify_taproot_key_spend,
};
use blockchain::adapters::l1_settlement::{BitcoinEsploraSettlement, EsploraConfig};
use blockchain::adapters::node_actor::{NodeConfig, NodeError, spawn_node_actor};
use blockchain::adapters::peer_identity::Libp2pPeerVerifier;
use blockchain::adapters::rest_api::{RpcState, spawn_rpc_server};
use blockchain::adapters::threshold_spend::verify_input as verify_threshold_spend;
use blockchain::domain::anchor::SignerPolicy;
use blockchain::domain::crypto::{MlDsaSecretSeed, PqKemSecretKey};
use blockchain::domain::error::DomainError;
use blockchain::domain::l1::{L1AnchorRecord, L2AnchorCommitment, PegOutBurnProof, PegOutReceipt};
use blockchain::domain::model::{
    BitcoinL1Origin, Block, BlockHeader, ChainTip, CommitteeConfig, DEFAULT_CHAIN_ID,
    FORCED_EXIT_TIMELOCK_L1_BLOCKS, OutPoint, Transaction, TxOut, UtxoEntry, compute_merkle_root,
};
use blockchain::domain::rotation::RotationParams;
use blockchain::domain::state::StumpValidator;
use blockchain::ports::settlement::{L1Settlement, SettlementError};
use rustreexo::stump::Stump;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static L1_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = L1_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_l1_{name}_{pid}_{id}.redb"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect rpc");
    let req = match body {
        Some(json) => format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    };
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.expect("read resp");

    let (head, body_part) = resp.split_once("\r\n\r\n").expect("valid HTTP response");
    let status_line = head.lines().next().expect("status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status_code, body_part.to_string())
}

#[tokio::test]
async fn pegout_burn_stateless_validation_never_enters_utreexo_and_rolls_back() {
    let bridge_db = TempDb::new("pegout_bridge");
    let val_db = TempDb::new("pegout_validator");

    let committee_seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().expect("seed").0)
        .collect();
    let committee_pks: Vec<_> = committee_seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(committee_pks).expect("bft committee");
    let voters: Vec<(u16, MlDsaSecretSeed)> = committee_seeds
        .iter()
        .take(3)
        .cloned()
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();

    let (alice_seed, _) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_seed.public_key().to_pubkey_hash();

    let mut bridge_cfg = NodeConfig::bridge(&bridge_db.path);
    bridge_cfg.committee = Some(committee.clone());
    let bridge = spawn_node_actor(bridge_cfg).expect("spawn bridge");

    let mut val_cfg = NodeConfig::validator(&val_db.path);
    val_cfg.committee = Some(committee);
    let validator = spawn_node_actor(val_cfg).expect("spawn validator");

    // Block 1: Mint coinbase funds to Alice.
    let pkg1 = bridge
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("mine block 1");
    validator
        .apply_remote_block(pkg1.clone())
        .await
        .expect("sync block 1 to validator");

    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_utxo = UtxoEntry {
        value: pkg1.block.transactions[0].body.outputs[0].value,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    // Negative domain validations on TxOut::pegout before submitting valid tx:
    let dest_kp = TaprootKeypair::generate().expect("dest kp");
    let dest_spk = dest_kp.p2tr_script_pubkey().expect("p2tr spk").into_bytes();

    // 1. Dust < 546 sats rejected.
    let mut dust_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![TxOut::pegout(545, dest_spk.clone(), false)],
    );
    dust_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_utxo)])
        .expect("sign");
    let dust_err = StumpValidator::validate_standalone_tx(&dust_tx, DEFAULT_CHAIN_ID, |_| {
        Some(cb1_utxo.clone())
    });
    assert!(matches!(
        dust_err,
        Err(DomainError::PegOutBelowMinimum { value: 545, .. })
    ));

    // 2. Empty and oversized script_pubkey rejected.
    let mut empty_script_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![TxOut::pegout(1_000, vec![], false)],
    );
    empty_script_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_utxo)])
        .expect("sign");
    assert!(matches!(
        StumpValidator::validate_standalone_tx(&empty_script_tx, DEFAULT_CHAIN_ID, |_| Some(
            cb1_utxo.clone()
        )),
        Err(DomainError::InvalidPegOutOutput { .. })
    ));

    let mut big_script_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![TxOut::pegout(1_000, vec![0x51; 65], false)],
    );
    big_script_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_utxo)])
        .expect("sign");
    assert!(matches!(
        StumpValidator::validate_standalone_tx(&big_script_tx, DEFAULT_CHAIN_ID, |_| Some(
            cb1_utxo.clone()
        )),
        Err(DomainError::InvalidPegOutOutput { .. })
    ));

    // 3. Tampered burn commitment recipient_pk_hash rejected.
    let mut bad_hash_out = TxOut::pegout(1_000, dest_spk.clone(), false);
    bad_hash_out.recipient_pk_hash[0] ^= 0xff;
    let mut bad_hash_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![bad_hash_out],
    );
    bad_hash_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_utxo)])
        .expect("sign");
    assert!(matches!(
        StumpValidator::validate_standalone_tx(&bad_hash_tx, DEFAULT_CHAIN_ID, |_| Some(
            cb1_utxo.clone()
        )),
        Err(DomainError::InvalidPegOutOutput { .. })
    ));

    // 4. Peg-out inside coinbase rejected by validate_block_stateless.
    let bad_cb = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        2,
        vec![TxOut::pegout(1_000, dest_spk.clone(), false)],
    );
    let mut bad_block = Block {
        header: BlockHeader {
            chain_id: DEFAULT_CHAIN_ID,
            committee_hash: [0; 32],
            committee_update_hash: [0; 32],
            vault_update_hash: [0u8; 32],
            height: 2,
            prev_block_hash: pkg1.block.hash(),
            merkle_root: compute_merkle_root(std::slice::from_ref(&bad_cb)).expect("mr"),
            utreexo_root_hash: [0u8; 32],
            bitcoin_anchor_txid: [0u8; 32],
            l1_anchor_height: 100,
            timestamp: pkg1.block.header.timestamp,
        },
        transactions: vec![bad_cb],
        committee_votes: Vec::new(),
        committee_update: None,
        vault_update: None,
    };
    for (idx, s) in &voters {
        bad_block.add_validator_vote(*idx, s);
    }
    let stump1 = Stump::new();
    let tip1 = ChainTip {
        height: 1,
        tip_hash: pkg1.block.hash(),
        tip_timestamp: pkg1.block.header.timestamp,
        l1_anchor_height: 100,
    };
    let cb_err = StumpValidator::validate_block_stateless(
        &stump1,
        &tip1,
        &CommitteeConfig::open_test(),
        DEFAULT_CHAIN_ID,
        100,
        &bad_block,
        &[],
        &rustreexo::proof::Proof::default(),
    );
    assert!(matches!(
        cb_err,
        Err(DomainError::InvalidPegOutOutput { tx_index: 0, .. })
    ));

    // Now submit valid Peg-Out burn (50,000 sats + 500 sat fee -> change UTXO at vout 1).
    let pegout_tx = bridge
        .build_and_submit_pegout(alice_seed.clone(), dest_spk.clone(), 50_000, 500, false)
        .await
        .expect("submit pegout");
    let pegout_txid = pegout_tx.txid().expect("pegout txid");

    // Block 2 (no coinbase reward so Alice UTXO count stays 1: only change vout 1).
    let pkg2 = bridge
        .produce_block(None, vec![], voters, [0u8; 32], 100)
        .await
        .expect("mine block 2");
    validator
        .apply_remote_block(pkg2)
        .await
        .expect("sync block 2 to stateless validator");

    let val_status = validator.status().await.expect("val status");
    assert_eq!(val_status.height, 2);
    assert_eq!(
        val_status.utxo_count, 0,
        "validator must stay 100% stateless"
    );

    // Bridge UTXO index contains ONLY Alice's change at vout 1; burn output vout 0 never entered Utreexo/UTXO_TABLE!
    let bridge_bal = bridge.get_balance(alice_hash).await.expect("alice bal");
    assert_eq!(bridge_bal.utxos.len(), 1);
    assert_eq!(
        bridge_bal.utxos[0].outpoint,
        OutPoint {
            txid: pegout_txid,
            vout: 1
        }
    );
    assert_eq!(bridge_bal.confirmed, cb1_utxo.value - 50_500);

    let spend_burn_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: pegout_txid,
            vout: 0,
        }],
        vec![TxOut::standard(10_000, alice_hash)],
    );
    let submit_burn_err = bridge.submit_tx(spend_burn_tx).await;
    assert!(matches!(
        submit_burn_err,
        Err(NodeError::Mempool(_)) | Err(NodeError::Domain(DomainError::UtxoNotFound(_)))
    ));

    // Peg-Out receipt persisted atomically on both Bridge and Validator.
    let pegouts_bridge = bridge.list_pegouts(0).await.expect("bridge pegouts");
    let pegouts_val = validator.list_pegouts(0).await.expect("val pegouts");
    assert_eq!(pegouts_bridge.len(), 1);
    assert_eq!(pegouts_bridge, pegouts_val);
    assert_eq!(pegouts_bridge[0].l2_txid, pegout_txid);
    assert_eq!(pegouts_bridge[0].amount_sats, 50_000);
    assert_eq!(pegouts_bridge[0].l1_script_pubkey, dest_spk);

    // Atomic rollback removes Peg-Out receipt from PEGOUTS_TABLE as well.
    bridge.rollback_tip().await.expect("rollback block 2");
    assert!(
        bridge
            .list_pegouts(0)
            .await
            .expect("pegouts after rollback")
            .is_empty()
    );

    validator.shutdown().await;
    bridge.shutdown().await;
}

#[test]
fn pegout_burn_proof_bft_quorum_and_odd_merkle_verification() {
    let committee_seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().expect("seed").0)
        .collect();
    let committee = CommitteeConfig::bft(committee_seeds.iter().map(|s| s.public_key()).collect())
        .expect("bft committee");

    let (alice_seed, _) = MlDsaSecretSeed::generate().expect("alice");
    let alice_pk_hash = alice_seed.public_key().to_pubkey_hash();
    let l1_spk = vec![0x51, 0x20, 0xaa]; // simulated valid length-3 witness script or test p2tr bytes
    let dummy_entry = UtxoEntry {
        value: 200_000,
        recipient_pk_hash: alice_pk_hash,
        height: 1,
    };

    // Build 5 transactions (odd count exercises odd-trailing-node Merkle promotion!).
    let tx0 = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        2,
        vec![TxOut::standard(50_000, [0x01; 32])],
    );
    let mut tx1 = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: [0x11; 32],
            vout: 0,
        }],
        vec![TxOut::standard(10_000, [0x02; 32])],
    );
    tx1.sign_all_inputs(&[(&alice_seed, &dummy_entry)])
        .expect("sign tx1");

    let mut tx2 = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: [0x22; 32],
            vout: 0,
        }],
        vec![TxOut::standard(20_000, [0x03; 32])],
    );
    tx2.sign_all_inputs(&[(&alice_seed, &dummy_entry)])
        .expect("sign tx2");

    let mut tx3 = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: [0x33; 32],
            vout: 0,
        }],
        vec![TxOut::standard(30_000, [0x04; 32])],
    );
    tx3.sign_all_inputs(&[(&alice_seed, &dummy_entry)])
        .expect("sign tx3");

    // Odd trailing transaction at index 4 is the Peg-Out burn (with forced_exit = true).
    let mut tx4 = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: [0x44; 32],
            vout: 0,
        }],
        vec![TxOut::pegout(80_000, l1_spk.clone(), true)],
    );
    tx4.sign_all_inputs(&[(&alice_seed, &dummy_entry)])
        .expect("sign tx4");

    let txs = vec![tx0, tx1, tx2, tx3, tx4];
    let merkle_root = compute_merkle_root(&txs).expect("merkle root");
    let mut block = Block {
        header: BlockHeader {
            chain_id: DEFAULT_CHAIN_ID,
            committee_hash: committee.committee_hash,
            committee_update_hash: [0; 32],
            vault_update_hash: [0u8; 32],
            height: 2,
            prev_block_hash: [0x99; 32],
            merkle_root,
            utreexo_root_hash: [0x88; 32],
            bitcoin_anchor_txid: [0u8; 32],
            l1_anchor_height: 850_000,
            timestamp: 1_700_000_100,
        },
        transactions: txs,
        committee_votes: Vec::new(),
        committee_update: None,
        vault_update: None,
    };
    for (idx, seed) in committee_seeds.iter().take(3).enumerate() {
        block.add_validator_vote(idx as u16, seed);
    }

    let proof =
        PegOutBurnProof::build_from_block(&block, &committee, 4, 0).expect("build burn proof");
    assert_eq!(
        proof.forced_exit_timelock_blocks,
        FORCED_EXIT_TIMELOCK_L1_BLOCKS
    );
    assert!(proof.receipt.forced_exit);
    assert_eq!(proof.receipt.l1_script_pubkey, l1_spk);
    proof
        .verify(
            &committee,
            &RotationParams::default(),
            DEFAULT_CHAIN_ID,
            &Libp2pPeerVerifier,
        )
        .expect("valid burn proof");

    proof
        .verify_self_contained(DEFAULT_CHAIN_ID)
        .expect("self-contained: embedded epoch matches header.committee_hash");
    assert_eq!(&proof.committee, committee.epoch());

    // The embedded committee must be the one the header commits to: swapping in another epoch
    // (even with the same keys, e.g. a later epoch number) breaks `H(epoch) == committee_hash`.
    let mut wrong_epoch = proof.clone();
    wrong_epoch.committee.epoch = 1;
    assert!(matches!(
        wrong_epoch.verify_self_contained(DEFAULT_CHAIN_ID),
        Err(DomainError::CommitteeHashMismatch { .. })
    ));
    // A proof for another network's committee fails too.
    assert!(matches!(
        proof.verify_self_contained(0x5154_5354),
        Err(DomainError::InvalidChainId { .. })
    ));
    // A verifier that trusts a different committee rejects the proof.
    let other = CommitteeConfig::bft(
        (10u8..14)
            .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap().public_key())
            .collect(),
    )
    .unwrap();
    assert!(matches!(
        proof.verify(
            &other,
            &RotationParams::default(),
            DEFAULT_CHAIN_ID,
            &Libp2pPeerVerifier
        ),
        Err(DomainError::CommitteeHashMismatch { .. })
    ));
    // A burn proof cannot be built with a committee that did not sign the block.
    assert!(matches!(
        PegOutBurnProof::build_from_block(&block, &other, 4, 0),
        Err(DomainError::CommitteeHashMismatch { .. })
    ));

    // Tampered amount rejected.
    let mut bad_amt = proof.clone();
    bad_amt.receipt.amount_sats += 1;
    assert!(matches!(
        bad_amt.verify(
            &committee,
            &RotationParams::default(),
            DEFAULT_CHAIN_ID,
            &Libp2pPeerVerifier
        ),
        Err(DomainError::InvalidPegOutProof(_))
    ));

    // Tampered Merkle sibling rejected.
    let mut bad_merkle = proof.clone();
    bad_merkle.merkle_proof.steps[0].sibling[0] ^= 0xff;
    assert_eq!(
        bad_merkle.verify(
            &committee,
            &RotationParams::default(),
            DEFAULT_CHAIN_ID,
            &Libp2pPeerVerifier
        ),
        Err(DomainError::InvalidMerkleProof)
    );

    // Insufficient BFT quorum (< 3 of 4) rejected.
    let mut low_quorum = proof;
    low_quorum.committee_votes.pop();
    assert!(matches!(
        low_quorum.verify(
            &committee,
            &RotationParams::default(),
            DEFAULT_CHAIN_ID,
            &Libp2pPeerVerifier
        ),
        Err(DomainError::InsufficientQuorum {
            actual: 2,
            required: 3
        })
    ));
}

#[test]
fn taproot_anchor_cooperative_pegout_and_forced_exit_bip340_crypto() {
    let fed_kp = TaprootKeypair::generate().expect("fed kp");
    let recovery_kp = TaprootKeypair::generate().expect("recovery kp");
    let user_kp = TaprootKeypair::generate().expect("user kp");

    assert_eq!(format!("{fed_kp:?}"), "TaprootKeypair([REDACTED])");

    // 1. BIP-341 Taproot L2 Anchor transaction + verification.
    let commitment = L2AnchorCommitment {
        chain_id: DEFAULT_CHAIN_ID,
        l2_height: 42,
        l2_block_hash: [0xaa; 32],
        utreexo_root_hash: [0xbb; 32],
        pegout_merkle_root: [0xcc; 32],
        zk_anchor: None,
    };
    // R8: the anchor spends a 2-of-3 signer policy through its multi_a script path.
    let signer_kps: Vec<TaprootKeypair> = (0..3)
        .map(|_| TaprootKeypair::generate().expect("signer kp"))
        .collect();
    let signers = SignerPolicy::new(
        signer_kps
            .iter()
            .map(|k| k.x_only_public_key().unwrap().serialize())
            .collect(),
        2,
    );
    let anchor_funding = L1FundingUtxo {
        txid: Txid::from_byte_array([0x12; 32]),
        vout: 0,
        value_sats: 20_000,
        script_pubkey: signers.script_pubkey().expect("spk"),
    };
    let (anchor_tx, _anchor_spk) = build_and_sign_anchor_tx(
        L1OutputMode::TaprootP2tr,
        &signers,
        &[&signer_kps[2], &signer_kps[0]],
        &anchor_funding,
        &commitment,
        1_000,
    )
    .expect("build anchor tx");
    assert!(
        build_and_sign_anchor_tx(
            L1OutputMode::TaprootP2tr,
            &signers,
            &[&signer_kps[1]],
            &anchor_funding,
            &commitment,
            1_000,
        )
        .is_err(),
        "one signer key alone cannot anchor"
    );
    assert!(
        build_and_sign_anchor_tx(
            L1OutputMode::TaprootP2tr,
            &signers,
            &[&signer_kps[0], &fed_kp],
            &anchor_funding,
            &commitment,
            1_000,
        )
        .is_err(),
        "a key outside the policy does not sign"
    );

    verify_taproot_anchor_tx(&anchor_tx, &commitment).expect("verify anchor outputs");
    verify_threshold_spend(&anchor_tx, 0, &[anchor_funding.to_prevout()], &signers)
        .expect("verify anchor multi_a script path");
    assert_eq!(
        anchor_tx.output[2].script_pubkey, anchor_funding.script_pubkey,
        "the change returns to the signers' script"
    );

    let mut wrong_commitment = commitment;
    wrong_commitment.utreexo_root_hash[0] ^= 0x01;
    assert!(verify_taproot_anchor_tx(&anchor_tx, &wrong_commitment).is_err());
    let fed_xonly = fed_kp.x_only_public_key().expect("fed xonly");

    // 2. TaprootVault (key-path federated + CSV script-path recovery).
    let rec_xonly = recovery_kp.x_only_public_key().expect("rec xonly");
    let vault =
        TaprootVault::new(fed_xonly, rec_xonly, FORCED_EXIT_TIMELOCK_L1_BLOCKS).expect("vault");

    let vault_u1 = L1FundingUtxo {
        txid: Txid::from_byte_array([0x31; 32]),
        vout: 0,
        value_sats: 40_000,
        script_pubkey: vault.script_pubkey(),
    };
    let vault_u2 = L1FundingUtxo {
        txid: Txid::from_byte_array([0x32; 32]),
        vout: 1,
        value_sats: 60_000,
        script_pubkey: vault.script_pubkey(),
    };
    let user_spk = user_kp.p2tr_script_pubkey().expect("user spk");
    let coop_tx = build_and_sign_cooperative_pegout_tx(
        &fed_kp,
        vault.merkle_root(),
        &[vault_u1.clone(), vault_u2.clone()],
        &[(user_spk.clone(), 75_000)],
        1_000,
        vault.script_pubkey(),
    )
    .expect("coop pegout");

    let coop_prevouts = [vault_u1.to_prevout(), vault_u2.to_prevout()];
    verify_taproot_key_spend(&coop_tx, 0, &coop_prevouts).expect("coop input 0 schnorr");
    verify_taproot_key_spend(&coop_tx, 1, &coop_prevouts).expect("coop input 1 schnorr");

    // 3. Forced Exit script-path spend with BIP-112 CSV timelock (144 blocks).
    let mut forced_tx =
        build_and_sign_forced_exit_tx(&vault, &recovery_kp, &vault_u1, user_spk, 1_000)
            .expect("forced exit tx");
    let forced_prevouts = [vault_u1.to_prevout()];
    verify_taproot_forced_exit_spend(&forced_tx, 0, &forced_prevouts, &vault)
        .expect("verify forced exit script-path");

    // Sequence < 144 must fail verification.
    let saved_seq = forced_tx.input[0].sequence;
    forced_tx.input[0].sequence = Sequence::from_height(143);
    assert!(verify_taproot_forced_exit_spend(&forced_tx, 0, &forced_prevouts, &vault).is_err());
    forced_tx.input[0].sequence = saved_seq;

    // Tampered Schnorr signature must fail verification.
    let mut bad_wit_items: Vec<Vec<u8>> = forced_tx.input[0]
        .witness
        .iter()
        .map(|s| s.to_vec())
        .collect();
    bad_wit_items[0][0] ^= 0xff;
    forced_tx.input[0].witness = bitcoin::Witness::from_slice(&bad_wit_items);
    assert!(verify_taproot_forced_exit_spend(&forced_tx, 0, &forced_prevouts, &vault).is_err());

    // Valid Signet bech32m vault address formatting check.
    assert!(
        vault
            .address(BitcoinNetwork::Signet)
            .to_string()
            .starts_with("tb1p")
    );
}

#[derive(Default)]
struct MockEsploraState {
    tip_height: u32,
    txs: HashMap<String, serde_json::Value>,
    addr_utxos: HashMap<String, Vec<serde_json::Value>>,
    broadcasted_raw_txs: Vec<String>,
}

async fn mock_height(State(st): State<Arc<Mutex<MockEsploraState>>>) -> impl IntoResponse {
    let tip = st.lock().expect("lock").tip_height;
    (StatusCode::OK, tip.to_string())
}

async fn mock_get_tx(
    State(st): State<Arc<Mutex<MockEsploraState>>>,
    AxumPath(txid): AxumPath<String>,
) -> impl IntoResponse {
    let guard = st.lock().expect("lock");
    match guard.txs.get(&txid) {
        Some(v) => (StatusCode::OK, Json(v.clone())).into_response(),
        None => (StatusCode::NOT_FOUND, "Transaction not found").into_response(),
    }
}

async fn mock_addr_utxos(
    State(st): State<Arc<Mutex<MockEsploraState>>>,
    AxumPath(addr): AxumPath<String>,
) -> impl IntoResponse {
    let guard = st.lock().expect("lock");
    let list = guard.addr_utxos.get(&addr).cloned().unwrap_or_default();
    (StatusCode::OK, Json(serde_json::Value::Array(list)))
}

async fn mock_broadcast_tx(
    State(st): State<Arc<Mutex<MockEsploraState>>>,
    body: String,
) -> impl IntoResponse {
    let raw = match hex::decode(body.trim()) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let tx: BtcTransaction = match bitcoin::consensus::deserialize(&raw) {
        Ok(t) => t,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let txid = tx.compute_txid().to_string();
    st.lock()
        .expect("lock")
        .broadcasted_raw_txs
        .push(body.trim().to_string());
    (StatusCode::OK, txid).into_response()
}

#[tokio::test]
async fn esplora_mock_end_to_end_pegin_anchor_and_pegout_rpc() {
    let (alice_seed, _) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_seed.public_key().to_pubkey_hash();

    let fed_kp = TaprootKeypair::generate().expect("fed kp");
    let recovery_kp = TaprootKeypair::generate().expect("rec kp");
    let vault = TaprootVault::new(
        fed_kp.x_only_public_key().expect("fed xonly"),
        recovery_kp.x_only_public_key().expect("rec xonly"),
        FORCED_EXIT_TIMELOCK_L1_BLOCKS,
    )
    .expect("vault");
    let vault_addr = vault.address(BitcoinNetwork::Signet);
    // The on-chain descriptor derives exactly this vault.
    let vault_descriptor = blockchain::domain::vault::VaultDescriptor {
        internal_key: fed_kp.x_only_public_key().expect("fed xonly").serialize(),
        recovery_key: recovery_kp
            .x_only_public_key()
            .expect("rec xonly")
            .serialize(),
        timelock_blocks: FORCED_EXIT_TIMELOCK_L1_BLOCKS,
    };
    assert_eq!(
        vault_descriptor.script_pubkey().expect("descriptor script"),
        vault.script_pubkey().into_bytes()
    );

    let anchor_kp = TaprootKeypair::generate().expect("anchor kp");
    // No anchoring rules on this network: the Bridge's key alone is the policy (1 of 1).
    let anchor_policy =
        SignerPolicy::new(vec![anchor_kp.x_only_public_key().unwrap().serialize()], 1);
    let anchor_addr = bitcoin::Address::from_script(
        &anchor_policy.script_pubkey().unwrap(),
        bitcoin::Network::Signet,
    )
    .expect("anchor addr");

    // Construct real bitcoin::Transaction for the Peg-In deposit (vault output + QPI1 OP_RETURN).
    let op_return_spk =
        build_pegin_op_return_script(DEFAULT_CHAIN_ID, &alice_hash).expect("op_return");
    let pegin_btc_tx = BtcTransaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![],
        output: vec![
            BtcTxOut {
                value: Amount::from_sat(120_000),
                script_pubkey: vault.script_pubkey(),
            },
            BtcTxOut {
                value: Amount::ZERO,
                script_pubkey: op_return_spk,
            },
        ],
    };
    let pegin_txid = pegin_btc_tx.compute_txid();
    let block_hash_hex = BlockHash::all_zeros().to_string();

    let anchor_funding_txid = Txid::from_byte_array([0x55; 32]);
    let mut mock_state = MockEsploraState {
        tip_height: 850_010,
        ..Default::default()
    };

    mock_state.txs.insert(
        pegin_txid.to_string(),
        serde_json::json!({
            "txid": pegin_txid.to_string(),
            "version": 2,
            "locktime": 0,
            "vin": [],
            "vout": [
                {
                    "value": 120_000u64,
                    "scriptpubkey": hex::encode(vault.script_pubkey().as_bytes())
                },
                {
                    "value": 0u64,
                    "scriptpubkey": hex::encode(pegin_btc_tx.output[1].script_pubkey.as_bytes())
                }
            ],
            "size": 120,
            "weight": 480,
            "status": {
                "confirmed": true,
                "block_height": 850_000u32,
                "block_hash": block_hash_hex,
                "block_time": 1_700_000_000u64
            },
            "fee": 500u64
        }),
    );

    mock_state.addr_utxos.insert(
        vault_addr.to_string(),
        vec![serde_json::json!({
            "txid": pegin_txid.to_string(),
            "vout": 0u32,
            "status": {
                "confirmed": true,
                "block_height": 850_000u32,
                "block_hash": block_hash_hex,
                "block_time": 1_700_000_000u64
            },
            "value": 120_000u64
        })],
    );

    mock_state.addr_utxos.insert(
        anchor_addr.to_string(),
        vec![serde_json::json!({
            "txid": anchor_funding_txid.to_string(),
            "vout": 0u32,
            "status": {
                "confirmed": true,
                "block_height": 850_005u32,
                "block_hash": block_hash_hex,
                "block_time": 1_700_000_100u64
            },
            "value": 50_000u64
        })],
    );

    let mock_state = Arc::new(Mutex::new(mock_state));
    let mock_router = Router::new()
        .route("/blocks/tip/height", get(mock_height))
        .route("/tx/{txid}", get(mock_get_tx))
        .route("/address/{addr}/utxo", get(mock_addr_utxos))
        .route("/tx", post(mock_broadcast_tx))
        .with_state(mock_state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock esplora");
    let mock_addr = listener.local_addr().expect("mock local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let mut esplora_cfg = EsploraConfig::new(
        format!("http://{mock_addr}"),
        BitcoinNetwork::Signet,
        DEFAULT_CHAIN_ID,
    );
    esplora_cfg.anchor_keypairs = vec![anchor_kp.clone()];
    esplora_cfg.anchor_fee_sats = 1_000;

    let settlement = Arc::new(BitcoinEsploraSettlement::new(esplora_cfg).expect("settlement"));
    let s_refresh = Arc::clone(&settlement);
    let tip = tokio::task::spawn_blocking(move || s_refresh.refresh_tip_height())
        .await
        .expect("join")
        .expect("refresh tip");
    assert_eq!(tip, 850_010);

    // Non-existent Peg-In tx must be rejected by Esplora verification.
    let s_fake = Arc::clone(&settlement);
    let fake_res = tokio::task::spawn_blocking(move || {
        s_fake.verify_pegin_output(
            &BitcoinL1Origin {
                l1_txid: [0x99; 32],
                l1_vout: 0,
                l1_block_height: 850_000,
            },
            120_000,
            &alice_hash,
        )
    })
    .await
    .expect("join");
    assert!(matches!(fake_res, Err(SettlementError::OriginNotFound(_))));

    let db = TempDb::new("esplora_e2e");
    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.l1_settlement = settlement;
    // The node hands the genesis vault to the L1 observer, which then scans it.
    cfg.vault = Some(vault_descriptor);
    let node = spawn_node_actor(cfg).expect("spawn bridge node");

    let kem_pair = Arc::new(PqKemSecretKey::generate().expect("kem"));
    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        RpcState::new(node.clone(), Some(kem_pair)),
    )
    .await
    .expect("spawn rpc");

    // 1. Produce Block 1: Bridge automatically discovers and mints the matured Peg-In from Esplora!
    let pkg1 = node
        .produce_block(None, vec![], vec![], [0u8; 32], 100)
        .await
        .expect("mine block 1 with auto pegin");
    assert!(pkg1.block.transactions.iter().any(|t| t.is_pegin()));

    let bal = node.get_balance(alice_hash).await.expect("alice balance");
    assert_eq!(bal.confirmed, 120_000);

    // 2. Publish BIP-341 Taproot anchor via POST /l1/anchor -> verify raw L1 tx & GET /l1/anchors.
    let (status, anchor_body) = http_request(rpc.local_addr, "POST", "/l1/anchor", None).await;
    assert_eq!(status, 200, "POST /l1/anchor body={anchor_body}");
    let anchor_rec: L1AnchorRecord = serde_json::from_str(&anchor_body).expect("anchor rec json");
    assert!(anchor_rec.broadcast);
    assert_eq!(anchor_rec.commitment.l2_height, 1);

    let captured_raw_hex = {
        let guard = mock_state.lock().expect("lock");
        assert_eq!(guard.broadcasted_raw_txs.len(), 1);
        guard.broadcasted_raw_txs[0].clone()
    };
    let raw_bytes = hex::decode(&captured_raw_hex).expect("hex");
    let btc_anchor_tx: BtcTransaction =
        bitcoin::consensus::deserialize(&raw_bytes).expect("decode raw tx");
    assert_eq!(
        btc_anchor_tx.compute_txid().to_string(),
        anchor_rec.bitcoin_txid_display
    );

    verify_taproot_anchor_tx(&btc_anchor_tx, &anchor_rec.commitment)
        .expect("verify broadcasted taproot anchor outputs");
    let anchor_prevout = BtcTxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: anchor_policy.script_pubkey().expect("anchor spk"),
    };
    verify_threshold_spend(&btc_anchor_tx, 0, &[anchor_prevout], &anchor_policy)
        .expect("verify broadcasted anchor script path");

    let (status, anchors_list_body) =
        http_request(rpc.local_addr, "GET", "/l1/anchors", None).await;
    assert_eq!(status, 200);
    let anchors_list: Vec<L1AnchorRecord> =
        serde_json::from_str(&anchors_list_body).expect("anchors list json");
    assert_eq!(anchors_list, vec![anchor_rec]);

    // 3. Submit Peg-Out burn to a valid Signet Taproot address, mine Block 2, verify RPC /l1/pegouts + /proof.
    let signet_dest = vault_addr.to_string();
    let dest_spk = parse_bitcoin_address_script(&signet_dest, BitcoinNetwork::Signet)
        .expect("parse signet addr");
    let pegout_tx = node
        .build_and_submit_pegout(alice_seed, dest_spk, 60_000, 1_000, false)
        .await
        .expect("submit pegout");
    let pegout_txid_hex = hex::encode(pegout_tx.txid().expect("pegout txid"));

    let pkg2 = node
        .produce_block(None, vec![], vec![], [0u8; 32], 100)
        .await
        .expect("mine block 2 with pegout");
    assert_eq!(pkg2.block.header.height, 2);
    assert_ne!(
        pkg2.block.header.bitcoin_anchor_txid, [0u8; 32],
        "block 2 should embed latest_anchor_txid"
    );

    let (status, pegouts_body) = http_request(rpc.local_addr, "GET", "/l1/pegouts", None).await;
    assert_eq!(status, 200);
    let receipts: Vec<PegOutReceipt> = serde_json::from_str(&pegouts_body).expect("pegouts json");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].amount_sats, 60_000);
    assert!(receipts[0].amount_sats >= ANCHOR_DUST_SATS);

    let proof_path = format!("/l1/pegouts/{pegout_txid_hex}/0/proof");
    let (status, proof_body) = http_request(rpc.local_addr, "GET", &proof_path, None).await;
    assert_eq!(status, 200, "proof body={proof_body}");
    let proof: PegOutBurnProof = serde_json::from_str(&proof_body).expect("burn proof json");
    proof
        .verify(
            &CommitteeConfig::open_test(),
            &RotationParams::default(),
            DEFAULT_CHAIN_ID,
            &Libp2pPeerVerifier,
        )
        .expect("verify HTTP-returned burn proof");
    assert!(proof.epoch_chain.is_empty(), "no rotation: no epoch chain");

    // `?from_epoch=` picks where the epoch chain starts; past the signer it is rejected.
    let (status, body) = http_request(
        rpc.local_addr,
        "GET",
        &format!("{proof_path}?from_epoch=0"),
        None,
    )
    .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(
        serde_json::from_str::<PegOutBurnProof>(&body).unwrap(),
        proof
    );
    let (status, _) = http_request(
        rpc.local_addr,
        "GET",
        &format!("{proof_path}?from_epoch=1"),
        None,
    )
    .await;
    assert_eq!(status, 400);

    let (status_404, _) = http_request(
        rpc.local_addr,
        "GET",
        &format!("/l1/pegouts/{pegout_txid_hex}/9/proof"),
        None,
    )
    .await;
    assert_eq!(status_404, 404);

    rpc.shutdown();
    node.shutdown().await;
}
