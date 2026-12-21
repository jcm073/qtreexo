use blockchain::adapters::bridge_service::BridgeService;
use blockchain::adapters::mempool::{Mempool, MempoolConfig, MempoolError};
use blockchain::adapters::node_actor::{NodeConfig, NodeError, NodeMode, spawn_node_actor};
use blockchain::adapters::redb_store::RedbStore;
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::model::{
    CommitteeConfig, DEFAULT_CHAIN_ID, INITIAL_BLOCK_SUBSIDY, OutPoint, Transaction, TxOut,
    UtxoEntry,
};
use blockchain::ports::proof_provider::ProofService;
use blockchain::ports::storage::MAX_UNDO_HISTORY;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static PHASE_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = PHASE_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_node_{name}_{pid}_{id}.redb"));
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
async fn stateless_validator_zero_utxo_table_and_bft_quorum() {
    let db_bridge = TempDb::new("bridge");
    let db_val = TempDb::new("stateless_val");

    let seeds: Vec<MlDsaSecretSeed> = (1u8..=6)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks[0..4].to_vec()).unwrap();
    let voters = vec![
        (0u16, seeds[0].clone()),
        (1u16, seeds[1].clone()),
        (2u16, seeds[2].clone()),
    ];

    let mut cfg_bridge = NodeConfig::bridge(&db_bridge.path);
    cfg_bridge.committee = Some(committee.clone());
    let bridge = spawn_node_actor(cfg_bridge).unwrap();

    let mut cfg_val = NodeConfig::validator(&db_val.path);
    cfg_val.committee = Some(committee);
    let validator = spawn_node_actor(cfg_val).unwrap();

    // Block 1: coinbase to Alice (index 4)
    let pkg1 = bridge
        .produce_block(
            Some(pks[4].to_pubkey_hash()),
            vec![],
            voters.clone(),
            [0u8; 32],
            100,
        )
        .await
        .unwrap();
    validator.apply_remote_block(pkg1).await.unwrap();

    // Alice pays Bob (index 5)
    bridge
        .build_and_submit_payment(seeds[4].clone(), pks[5].to_pubkey_hash(), 40_000, 1_000)
        .await
        .unwrap();

    // Block 2: spends Alice's UTXO -> Validator verifies 100% statelessly!
    let pkg2 = bridge
        .produce_block(
            Some(pks[0].to_pubkey_hash()),
            vec![],
            voters,
            [0u8; 32],
            100,
        )
        .await
        .unwrap();
    validator.apply_remote_block(pkg2).await.unwrap();

    let v_status = validator.status().await.unwrap();
    assert_eq!(v_status.mode, NodeMode::Validator);
    assert_eq!(v_status.height, 2);
    // CRITICAL SCALABILITY INVARIANT: Stateless Validator stores ZERO UTXOs on disk!
    assert_eq!(v_status.utxo_count, 0);

    // Bridge has indexed UTXOs and exact balances
    let b_status = bridge.status().await.unwrap();
    assert_eq!(b_status.mode, NodeMode::Bridge);
    assert_eq!(b_status.height, 2);
    assert_eq!(b_status.utxo_count, 3);
    assert_eq!(
        bridge
            .get_balance(pks[5].to_pubkey_hash())
            .await
            .unwrap()
            .confirmed,
        40_000
    );

    bridge.shutdown().await;
    validator.shutdown().await;
}

#[tokio::test]
async fn undo_pruning_periodic_forest_checkpoints_and_address_index_recovery() {
    let db = TempDb::new("pruning_cp");
    let alice = MlDsaSecretSeed::from_bytes(&[21u8; 32]).unwrap();
    let bob = MlDsaSecretSeed::from_bytes(&[22u8; 32]).unwrap();
    let alice_h = alice.public_key().to_pubkey_hash();
    let bob_h = bob.public_key().to_pubkey_hash();

    let total_blocks = MAX_UNDO_HISTORY + 8; // 136 blocks (> 128 window and > 4 checkpoints of 32)
    {
        let handle = spawn_node_actor(NodeConfig::bridge(&db.path)).unwrap();
        // Block 1 gives Alice coinbase; blocks 2..=136 are empty/lightweight blocks
        handle
            .produce_block(Some(alice_h), vec![], vec![], [0u8; 32], 10)
            .await
            .unwrap();
        for _ in 2..=total_blocks {
            handle
                .produce_block(None, vec![], vec![], [0u8; 32], 10)
                .await
                .unwrap();
        }
        assert_eq!(handle.status().await.unwrap().height, total_blocks);
        handle.shutdown().await;
    }

    // Inspect underlying RedbStore directly: UNDO_TABLE must be capped at MAX_UNDO_HISTORY!
    {
        let store = RedbStore::open(&db.path).unwrap();
        assert_eq!(store.undo_count().unwrap(), MAX_UNDO_HISTORY);
        assert!(store.checkpoint_count().unwrap() >= 4);
    }

    // Reopen Bridge node from checkpoints, rollback 2 blocks (136 -> 134 across non-checkpoint heights),
    // and spend Alice's Block-1 UTXO to Bob using the O(log N + k) address index!
    {
        let handle = spawn_node_actor(NodeConfig::bridge(&db.path)).unwrap();
        handle.rollback_tip().await.unwrap();
        handle.rollback_tip().await.unwrap();
        assert_eq!(handle.status().await.unwrap().height, total_blocks - 2);

        handle
            .build_and_submit_payment(alice, bob_h, 123_456, 1_000)
            .await
            .unwrap();
        let pkg = handle
            .produce_block(Some(bob_h), vec![], vec![], [0u8; 32], 10)
            .await
            .unwrap();
        assert_eq!(pkg.block.header.height, total_blocks - 1);

        // Verify O(log N + k) address index returned exact balances for both Alice and Bob
        assert_eq!(
            handle.get_balance(alice_h).await.unwrap().confirmed,
            INITIAL_BLOCK_SUBSIDY - 124_456
        );
        assert_eq!(
            handle.get_balance(bob_h).await.unwrap().confirmed,
            INITIAL_BLOCK_SUBSIDY + 1_000 + 123_456
        );
        handle.shutdown().await;
    }
}

#[test]
fn validator_relay_mempool_evicts_oldest_fifo_when_full() {
    let mut pool = Mempool::new(MempoolConfig {
        max_txs: 2,
        min_fee: 0,
    });
    let tx1 = Transaction::coinbase(DEFAULT_CHAIN_ID, 1, vec![TxOut::standard(10, [1u8; 32])]);
    let tx2 = Transaction::coinbase(DEFAULT_CHAIN_ID, 2, vec![TxOut::standard(20, [2u8; 32])]);
    let tx3 = Transaction::coinbase(DEFAULT_CHAIN_ID, 3, vec![TxOut::standard(30, [3u8; 32])]);

    let id1 = pool
        .insert_for_compact_relay(tx1, DEFAULT_CHAIN_ID)
        .unwrap();
    let id2 = pool
        .insert_for_compact_relay(tx2, DEFAULT_CHAIN_ID)
        .unwrap();
    assert_eq!(pool.len(), 2);

    // Inserting tx3 must evict tx1 (oldest FIFO) while keeping tx2 and tx3 warm!
    let id3 = pool
        .insert_for_compact_relay(tx3, DEFAULT_CHAIN_ID)
        .unwrap();
    assert_eq!(pool.len(), 2);
    assert!(pool.get(&id1).is_none());
    assert!(pool.get(&id2).is_some());
    assert!(pool.get(&id3).is_some());
}

#[tokio::test]
async fn atomic_reorg_rollback_with_undo_data_and_alternative_fork() {
    let db = TempDb::new("reorg");
    let alice = MlDsaSecretSeed::from_bytes(&[10u8; 32]).unwrap();
    let bob = MlDsaSecretSeed::from_bytes(&[11u8; 32]).unwrap();
    let carol = MlDsaSecretSeed::from_bytes(&[12u8; 32]).unwrap();

    let alice_h = alice.public_key().to_pubkey_hash();
    let bob_h = bob.public_key().to_pubkey_hash();
    let carol_h = carol.public_key().to_pubkey_hash();

    let handle = spawn_node_actor(NodeConfig::bridge(&db.path)).unwrap();

    // Block 1: mint subsidy to Alice
    let pkg1 = handle
        .produce_block(Some(alice_h), vec![], vec![], [0u8; 32], 100)
        .await
        .unwrap();
    let tip1_hash = hex::encode(pkg1.block.hash());

    // Block 2 (original branch): Alice pays Bob 50_000
    handle
        .build_and_submit_payment(alice.clone(), bob_h, 50_000, 1_000)
        .await
        .unwrap();
    let pkg2 = handle
        .produce_block(Some(alice_h), vec![], vec![], [0u8; 32], 100)
        .await
        .unwrap();
    assert_eq!(pkg2.block.header.height, 2);
    assert_eq!(handle.get_balance(bob_h).await.unwrap().confirmed, 50_000);

    // Rollback Block 2 via UndoData!
    let undo = handle.rollback_tip().await.unwrap();
    assert_eq!(undo.height, 2);

    let status_after_undo = handle.status().await.unwrap();
    assert_eq!(status_after_undo.height, 1);
    assert_eq!(status_after_undo.tip_hash, tip1_hash);
    assert_eq!(handle.get_balance(bob_h).await.unwrap().confirmed, 0);
    assert_eq!(
        handle.get_balance(alice_h).await.unwrap().confirmed,
        INITIAL_BLOCK_SUBSIDY
    );

    // Mine alternative Block 2' paying Carol 70_000 instead of Bob (proves MemForest + Stump rolled back cleanly!)
    handle
        .build_and_submit_payment(alice.clone(), carol_h, 70_000, 500)
        .await
        .unwrap();
    let pkg2_alt = handle
        .produce_block(Some(alice_h), vec![], vec![], [0u8; 32], 100)
        .await
        .unwrap();
    assert_eq!(pkg2_alt.block.header.height, 2);
    assert_ne!(pkg2_alt.block.hash(), pkg2.block.hash());
    assert_eq!(handle.get_balance(bob_h).await.unwrap().confirmed, 0);
    assert_eq!(handle.get_balance(carol_h).await.unwrap().confirmed, 70_000);

    handle.shutdown().await;
}

#[test]
fn bridge_anti_dos_o1_filter_and_batch_proof_cache() {
    let alice = MlDsaSecretSeed::from_bytes(&[1u8; 32]).unwrap();
    let bob = MlDsaSecretSeed::from_bytes(&[2u8; 32]).unwrap();

    let mut bridge = BridgeService::new();
    let fake_op = OutPoint {
        txid: [0x99; 32],
        vout: 0,
    };
    let mut mempool = Mempool::new(MempoolConfig::default());

    // Unsigned/garbage tx referencing non-existent outpoint is rejected immediately by O(1) filter
    // BEFORE spending CPU on ML-DSA-65 signature verification!
    let spam_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![fake_op.clone()],
        vec![TxOut::standard(100, bob.public_key().to_pubkey_hash())],
    );
    let err = mempool
        .insert(
            spam_tx,
            DEFAULT_CHAIN_ID,
            Some(|op: &OutPoint| bridge.contains_utxo_fast(op)),
            |_| None,
        )
        .unwrap_err();
    assert!(matches!(err, MempoolError::FilteredUnknownOutpoint(op) if op == fake_op));

    // Add real leaf to bridge and test Batch Proof Cache hit + invalidation
    let real_op = OutPoint {
        txid: [0x11; 32],
        vout: 0,
    };
    let real_entry = UtxoEntry {
        value: 1_000,
        recipient_pk_hash: alice.public_key().to_pubkey_hash(),
        height: 1,
    };
    let leaf_hash = blockchain::domain::model::hash_utxo(&real_op, &real_entry);
    bridge
        .apply_delta(
            &[(real_op.clone(), real_entry.clone())],
            &[],
            &[leaf_hash],
            &[],
        )
        .unwrap();
    assert!(bridge.contains_utxo_fast(&real_op));
    assert_eq!(bridge.cache_len(), 0);

    let p1 = bridge
        .prove_outpoints(&[(real_op.clone(), real_entry.clone())])
        .unwrap();
    assert_eq!(bridge.cache_len(), 1);
    let p2 = bridge
        .prove_outpoints(&[(real_op.clone(), real_entry)])
        .unwrap();
    assert_eq!(p1, p2);

    // Applying a new block delta invalidates the batch proof cache automatically
    bridge.apply_delta(&[], &[], &[], &[]).unwrap();
    assert_eq!(bridge.cache_len(), 0);
}

#[tokio::test]
async fn validator_rejects_unauthorized_block_without_quorum() {
    let db_b = TempDb::new("unauth_b");
    let db_v = TempDb::new("unauth_v");
    let seeds: Vec<MlDsaSecretSeed> = (1u8..=4)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks.clone()).unwrap();

    // Bridge produces unsigned block (open committee), Validator enforces BFT -> rejected!
    let bridge = spawn_node_actor(NodeConfig::bridge(&db_b.path)).unwrap();
    let mut v_cfg = NodeConfig::validator(&db_v.path);
    v_cfg.committee = Some(committee);
    let validator = spawn_node_actor(v_cfg).unwrap();

    let unsigned_pkg = bridge
        .produce_block(
            Some(pks[0].to_pubkey_hash()),
            vec![],
            vec![],
            [0u8; 32],
            100,
        )
        .await
        .unwrap();

    // The open committee's block commits to another committee_hash: foreign to the validator.
    let err = validator
        .apply_remote_block(unsigned_pkg.clone())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        NodeError::Domain(DomainError::CommitteeHashMismatch { .. })
    ));
    // Even relabeled for the validator's committee, an unsigned block lacks the quorum.
    let mut relabeled = unsigned_pkg;
    relabeled.block.header.committee_hash =
        CommitteeConfig::bft(pks.clone()).unwrap().committee_hash;
    let err = validator.apply_remote_block(relabeled).await.unwrap_err();
    assert!(matches!(
        err,
        NodeError::Domain(DomainError::InsufficientQuorum {
            actual: 0,
            required: 3
        })
    ));
    assert_eq!(validator.status().await.unwrap().height, 0);

    bridge.shutdown().await;
    validator.shutdown().await;
}
