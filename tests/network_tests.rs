use blockchain::adapters::node_actor::{NodeConfig, NodeMode, spawn_node_actor};
use blockchain::adapters::p2p_network::{
    MAX_WIRE_DECOMPRESSED_BYTES, NetworkError, P2pConfig, WireMessage, ZSTD_COMPRESSION_LEVEL,
    decode_wire_message, encode_wire_message, spawn_p2p,
};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{CommitteeConfig, CompactBlock, DEFAULT_CHAIN_ID, Transaction, TxOut};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NET_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = NET_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_net_{name}_{pid}_{id}.redb"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[test]
fn zstd_wire_roundtrip_and_zip_bomb_protection() {
    let tx = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        1,
        vec![TxOut::standard(123_456, [0x11; 32])],
    );
    let msg = WireMessage::NewTransaction(tx.clone());
    let encoded = encode_wire_message(&msg).expect("encode");
    let decoded = decode_wire_message(&encoded).expect("decode");
    match decoded {
        WireMessage::NewTransaction(got) => assert_eq!(got, tx),
        _ => panic!("unexpected wire variant"),
    }

    let huge = vec![0u8; MAX_WIRE_DECOMPRESSED_BYTES + 1024];
    let bomb = zstd::bulk::compress(&huge, ZSTD_COMPRESSION_LEVEL).expect("compress bomb");
    assert!(bomb.len() < 4096);

    let err = decode_wire_message(&bomb).unwrap_err();
    assert!(matches!(err, NetworkError::PayloadTooLarge { .. }));
}

#[tokio::test]
async fn compact_block_relay_between_bridge_and_stateless_validator_with_bft() {
    let db_a = TempDb::new("bridge_a");
    let db_b = TempDb::new("validator_b");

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

    // Node A: Bridge + BFT producer
    let mut cfg_a = NodeConfig::bridge(&db_a.path);
    cfg_a.committee = Some(committee.clone());
    let node_a = spawn_node_actor(cfg_a).unwrap();

    // Node B: 100% Stateless Validator (zero UTXO_TABLE!)
    let mut cfg_b = NodeConfig::validator(&db_b.path);
    cfg_b.committee = Some(committee);
    let node_b = spawn_node_actor(cfg_b).unwrap();

    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![],
            kem_secret: None,
            identity_path: None,
            ..P2pConfig::default()
        },
        node_a.clone(),
    )
    .unwrap();
    let addr_a = tokio::time::timeout(Duration::from_secs(5), p2p_a.wait_for_listen_addr())
        .await
        .expect("timeout addr A")
        .expect("addr A");

    let mut p2p_b = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![addr_a],
            kem_secret: None,
            identity_path: None,
            ..P2pConfig::default()
        },
        node_b.clone(),
    )
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), p2p_b.wait_for_listen_addr())
        .await
        .expect("timeout addr B");

    tokio::time::sleep(Duration::from_millis(800)).await;

    // 1. Block 1: Bridge mints coinbase to Alice -> CompactBlock gossips to Validator B
    let pkg1 = node_a
        .produce_block(
            Some(pks[4].to_pubkey_hash()),
            vec![],
            voters.clone(),
            [0u8; 32],
            100,
        )
        .await
        .unwrap();

    let mut synced_1 = false;
    for _ in 0..30 {
        if node_b.status().await.unwrap().height == 1 {
            synced_1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced_1, "Validator B must receive Block 1 via CompactBlock");
    assert_eq!(
        node_b.status().await.unwrap().tip_hash,
        hex::encode(pkg1.block.hash())
    );

    // 2. Alice creates signed payment on Node A -> gossips to Validator B's compact relay mempool!
    node_a
        .build_and_submit_payment(seeds[4].clone(), pks[5].to_pubkey_hash(), 25_000, 500)
        .await
        .unwrap();

    let mut cached_on_b = false;
    for _ in 0..30 {
        if node_b.get_mempool_info().await.unwrap().count == 1 {
            cached_on_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(cached_on_b, "Validator B should cache Alice's tx for CompactBlock reconstruction");

    // 3. Block 2: Node A produces Block 2 -> check CompactBlock wire size vs FullBlock!
    let pkg2 = node_a
        .produce_block(
            Some(pks[4].to_pubkey_hash()),
            vec![],
            voters,
            [0u8; 32],
            100,
        )
        .await
        .unwrap();
    let full_wire = encode_wire_message(&WireMessage::FullBlock(pkg2.clone())).unwrap();
    let compact = CompactBlock::from_package(&pkg2).unwrap();
    let compact_wire = encode_wire_message(&WireMessage::CompactBlock(compact)).unwrap();
    assert!(
        compact_wire.len() < full_wire.len(),
        "CompactBlock ({} B) must be smaller than FullBlock ({} B)",
        compact_wire.len(),
        full_wire.len()
    );

    let mut synced_2 = false;
    for _ in 0..30 {
        if node_b.status().await.unwrap().height == 2 {
            synced_2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        synced_2,
        "Validator B must reconstruct & verify Block 2 statelessly from CompactBlock!"
    );

    let status_b = node_b.status().await.unwrap();
    assert_eq!(status_b.mode, NodeMode::Validator);
    assert_eq!(status_b.utxo_count, 0);
    assert_eq!(status_b.tip_hash, hex::encode(pkg2.block.hash()));
    assert_eq!(status_b.mempool_size, 0);

    p2p_a.shutdown();
    p2p_b.shutdown();
    node_a.shutdown().await;
    node_b.shutdown().await;
}
