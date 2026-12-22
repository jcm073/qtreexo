//! R1: network genesis (`genesis.json`), committee epochs and `committee_hash` binding.

use blockchain::adapters::bitcoin_taproot::{BitcoinNetwork, TaprootKeypair};
use blockchain::adapters::genesis_file::{
    GenesisJson, genesis_to_json, load_genesis_file, parse_genesis_json,
};
use blockchain::adapters::node_actor::{NodeConfig, NodeError, spawn_node_actor};
use blockchain::adapters::p2p_network::{P2pConfig, identify_protocol_version, spawn_p2p};
use blockchain::domain::anchor::{AnchoringParams, RecoveryParams, SignerPolicy};
use blockchain::domain::bft::{BftVote, VoteKind};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::genesis::Genesis;
use blockchain::domain::model::{
    CommitteeConfig, CommitteeEpoch, CommitteeMember, DEFAULT_CHAIN_ID, MAX_COMMITTEE_SIZE,
};
use blockchain::domain::rotation::RotationParams;
use blockchain::domain::state::StumpValidator;
use blockchain::domain::vault::{VaultDescriptor, VaultRotationParams};
use libp2p::identity::Keypair;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const TESTNET: u32 = 0x5154_5354;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(name: &str, ext: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("qtreexo_genesis_{name}_{pid}_{id}.{ext}"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn seeds(n: u8, offset: u8) -> Vec<MlDsaSecretSeed> {
    (0..n)
        .map(|i| MlDsaSecretSeed::from_bytes(&[offset + i; 32]).unwrap())
        .collect()
}

fn members(seeds: &[MlDsaSecretSeed]) -> Vec<CommitteeMember> {
    seeds
        .iter()
        .map(|s| CommitteeMember {
            ml_dsa_pk: s.public_key(),
            p2p_peer_id: Keypair::generate_ed25519().public().to_peer_id().to_bytes(),
        })
        .collect()
}

/// A fresh Peg-In vault descriptor.
fn regtest_vault() -> VaultDescriptor {
    let key = || {
        TaprootKeypair::generate()
            .unwrap()
            .x_only_public_key()
            .unwrap()
            .serialize()
    };
    VaultDescriptor {
        internal_key: key(),
        recovery_key: key(),
        timelock_blocks: 144,
    }
}

fn genesis(seeds: &[MlDsaSecretSeed]) -> Genesis {
    Genesis {
        chain_id: TESTNET,
        btc_network: "regtest".into(),
        timestamp: 1_766_000_000,
        committee: members(seeds),
        vaults: vec![regtest_vault()],
        rotation: RotationParams::default(),
        vault_rotation: VaultRotationParams::default(),
        anchoring: AnchoringParams {
            signers: Some(SignerPolicy::new(
                (0..3)
                    .map(|_| {
                        TaprootKeypair::generate()
                            .unwrap()
                            .x_only_public_key()
                            .unwrap()
                            .serialize()
                    })
                    .collect(),
                2,
            )),
            max_gap_blocks: 32,
            recovery: Some(RecoveryParams {
                keys: vec![
                    TaprootKeypair::generate()
                        .unwrap()
                        .x_only_public_key()
                        .unwrap()
                        .serialize(),
                ],
                threshold: 1,
                max_revoke_l1_blocks: 144,
            }),
        },
    }
}

#[test]
fn genesis_json_round_trips_and_hash_ignores_formatting() {
    let g = genesis(&seeds(4, 1));
    let json = genesis_to_json(&g).unwrap();
    let parsed = parse_genesis_json(&json).unwrap();
    assert_eq!(parsed, g);
    assert!(json.contains("\"chain_id\": \"0x51545354\""), "{json}");
    assert!(json.contains("12D3Koo"), "PeerIds are base58 in the file");

    // Same content, different whitespace and key order: same network identity.
    let file: GenesisJson = serde_json::from_str(&json).unwrap();
    let compact = serde_json::to_string(&serde_json::json!({
        "anchoring": file.anchoring,
        "vaults": file.vaults,
        "committee": file.committee,
        "timestamp": file.timestamp,
        "btc_network": file.btc_network,
        "chain_id": file.chain_id,
    }))
    .unwrap();
    assert_ne!(compact, json);
    assert_eq!(
        parse_genesis_json(&compact)
            .unwrap()
            .genesis_hash()
            .unwrap(),
        g.genesis_hash().unwrap()
    );

    let tmp = TempPath::new("roundtrip", "json");
    std::fs::write(&tmp.path, &json).unwrap();
    assert_eq!(load_genesis_file(&tmp.path).unwrap(), g);

    // Any consensus field changes the hash.
    let mut other = g.clone();
    other.timestamp += 1;
    assert_ne!(other.genesis_hash().unwrap(), g.genesis_hash().unwrap());
    let mut other = g.clone();
    other.vaults.clear();
    assert_ne!(other.genesis_hash().unwrap(), g.genesis_hash().unwrap());

    // Committee epoch 0 from the genesis is bound to its chain id.
    let committee = g.committee_config().unwrap();
    assert_eq!(committee.quorum_threshold, 3);
    assert_eq!(committee.epoch().epoch, 0);
    assert_eq!(committee.epoch().activation_height, 1);
    assert_eq!(
        committee.committee_hash,
        g.committee_epoch().unwrap().hash(TESTNET)
    );
    assert_ne!(
        committee.committee_hash,
        g.committee_epoch().unwrap().hash(DEFAULT_CHAIN_ID)
    );
    assert_eq!(g.vault(), Some(g.vaults[0]));
    // The file carries the derived address, and it must match the descriptor.
    let address = file.vaults[0].address.clone().unwrap();
    assert!(address.starts_with("bcrt1p"), "{address}");
    assert_eq!(
        blockchain::adapters::bitcoin_taproot::vault_address(&g.vaults[0], BitcoinNetwork::Regtest)
            .unwrap(),
        address
    );
}

#[test]
fn invalid_genesis_files_are_rejected() {
    let base = genesis(&seeds(4, 1));
    let base_json: serde_json::Value =
        serde_json::from_str(&genesis_to_json(&base).unwrap()).unwrap();
    let reject = |mutate: &dyn Fn(&mut serde_json::Value), why: &str| {
        let mut v = base_json.clone();
        mutate(&mut v);
        assert!(
            parse_genesis_json(&v.to_string()).is_err(),
            "accepted a genesis with {why}"
        );
    };

    reject(
        &|v| {
            v["committee"].as_array_mut().unwrap().truncate(3);
        },
        "3 members (BFT needs N >= 4)",
    );
    reject(
        &|v| {
            let first = v["committee"][0].clone();
            v["committee"].as_array_mut().unwrap()[1] = first;
        },
        "a duplicated member",
    );
    reject(
        &|v| {
            let pid = v["committee"][0]["peer_id"].clone();
            v["committee"][1]["peer_id"] = pid;
        },
        "a duplicated PeerId",
    );
    reject(
        &|v| v["committee"][0]["peer_id"] = "not-a-peer-id".into(),
        "a bad PeerId",
    );
    reject(
        &|v| v["committee"][0]["ml_dsa_pk"] = "abcd".into(),
        "a short key",
    );
    reject(
        &|v| v["chain_id"] = "51545354".into(),
        "a chain id without 0x",
    );
    reject(
        &|v| v["btc_network"] = "litecoin".into(),
        "an unknown network",
    );
    reject(
        &|v| v["vaults"][0]["address"] = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into(),
        "a vault address that does not match its descriptor",
    );
    reject(
        &|v| {
            let k = v["vaults"][0]["internal_key"].clone();
            v["vaults"][0]["recovery_key"] = k;
        },
        "a vault whose two keys are equal",
    );
    reject(
        &|v| v["vaults"][0]["timelock_blocks"] = 10.into(),
        "a vault Forced Exit timelock below 144 blocks",
    );
    reject(
        &|v| v["vault_rotation"] = serde_json::json!({"grace_l1_blocks": 2}),
        "a grace window below 6 L1 blocks",
    );
    reject(
        &|v| {
            v["vault_rotation"] =
                serde_json::json!({"grace_l1_blocks": 200, "emergency_delay_l1_blocks": 100})
        },
        "an emergency delay shorter than the grace window",
    );
    reject(
        &|v| {
            let vault = v["vaults"][0].clone();
            v["vaults"].as_array_mut().unwrap().push(vault);
        },
        "two genesis vaults",
    );
    // The signers' address is derived and checked; the mutations below drop it so the
    // policy rule itself is what rejects them.
    let signers = |v: &mut serde_json::Value| {
        v["anchoring"]["signers"]
            .as_object_mut()
            .unwrap()
            .remove("address");
    };
    reject(
        &|v| {
            signers(v);
            let k = v["anchoring"]["signers"]["keys"][0].clone();
            v["anchoring"]["signers"]["keys"][1] = k;
        },
        "a duplicated anchor signer key",
    );
    reject(
        &|v| {
            signers(v);
            v["anchoring"]["signers"]["keys"][0] = "00".repeat(32).into();
        },
        "an anchor signer key that is not a valid x-only key",
    );
    reject(
        &|v| v["anchoring"]["signers"]["keys"][0] = "abcd".into(),
        "a short anchor signer key",
    );
    reject(
        &|v| {
            signers(v);
            v["anchoring"]["signers"]["threshold"] = 4.into();
        },
        "a signer threshold above the number of keys",
    );
    reject(
        &|v| {
            let other = v["anchoring"]["recovery"]["address"].clone();
            v["anchoring"]["signers"]["address"] = other;
        },
        "a signers address that does not match the keys",
    );
    reject(
        &|v| {
            signers(v);
            let k = v["anchoring"]["recovery"]["keys"][0].clone();
            v["anchoring"]["signers"]["keys"][2] = k;
        },
        "a key that is both an anchor signer and a recovery key",
    );
    reject(
        &|v| v["anchoring"]["keys"] = serde_json::json!(["ab".repeat(32)]),
        "the pre-R8 anchoring.keys field",
    );
    reject(
        &|v| v["anchoring"]["max_gap_blocks"] = 0.into(),
        "a zero anchor gap threshold",
    );
    reject(&|v| v["extra"] = 1.into(), "an unknown field");
    reject(
        &|v| v["committee"] = serde_json::json!([]),
        "an empty committee",
    );

    // A single-member genesis (local dev network) is valid.
    let single = genesis(&seeds(1, 1));
    assert_eq!(single.committee_config().unwrap().quorum_threshold, 1);

    // MAX_COMMITTEE_SIZE is a hard bound.
    let too_many = seeds(MAX_COMMITTEE_SIZE as u8 + 1, 100);
    assert!(matches!(
        genesis(&too_many).validate(),
        Err(DomainError::InvalidCommitteeConfig(_))
    ));
    assert!(CommitteeConfig::bft(too_many.iter().map(|s| s.public_key()).collect()).is_err());
    let max = seeds(MAX_COMMITTEE_SIZE as u8, 100);
    assert_eq!(
        genesis(&max).committee_config().unwrap().quorum_threshold,
        (2 * MAX_COMMITTEE_SIZE) / 3 + 1
    );

    // A forged epoch with a non-canonical quorum (e.g. 1-of-4) is structurally invalid.
    let mut weak = genesis(&seeds(4, 1)).committee_epoch().unwrap();
    weak.quorum_threshold = 1;
    assert!(CommitteeConfig::from_epoch(TESTNET, weak).is_err());
}

/// Same keys, different epoch: blocks and nil votes signed under one committee are invalid
/// under the other, so a vote cannot be replayed across committee epochs.
#[test]
fn committee_hash_binds_blocks_and_votes_to_one_epoch() {
    let s = seeds(4, 1);
    let m = members(&s);
    let epoch0 =
        CommitteeConfig::from_epoch(TESTNET, CommitteeEpoch::new(0, 1, m.clone()).unwrap())
            .unwrap();
    let epoch1 =
        CommitteeConfig::from_epoch(TESTNET, CommitteeEpoch::new(1, 50, m).unwrap()).unwrap();
    assert_eq!(epoch0.members, epoch1.members);
    assert_ne!(epoch0.committee_hash, epoch1.committee_hash);

    let nil = BftVote::sign(
        TESTNET,
        &epoch0.committee_hash,
        60,
        0,
        VoteKind::Precommit,
        2,
        None,
        &s[2],
    );
    nil.verify(&epoch0, TESTNET)
        .expect("valid under its own epoch");
    assert!(
        nil.verify(&epoch1, TESTNET).is_err(),
        "nil vote replayed under epoch 1"
    );

    let mut block = blockchain::domain::model::Block {
        header: blockchain::domain::model::BlockHeader {
            chain_id: TESTNET,
            committee_hash: epoch0.committee_hash,
            committee_update_hash: [0; 32],
            vault_update_hash: [0u8; 32],
            height: 60,
            prev_block_hash: [1; 32],
            merkle_root: [0; 32],
            utreexo_root_hash: [0; 32],
            bitcoin_anchor_txid: [0; 32],
            l1_anchor_height: 0,
            timestamp: 0,
        },
        transactions: Vec::new(),
        committee_votes: Vec::new(),
        committee_update: None,
        vault_update: None,
    };
    for (i, seed) in s.iter().take(3).enumerate() {
        block.add_validator_vote(i as u16, seed);
    }
    StumpValidator::verify_committee_quorum(&epoch0, &block).expect("signed by epoch 0");
    assert!(matches!(
        StumpValidator::verify_committee_quorum(&epoch1, &block),
        Err(DomainError::CommitteeHashMismatch { .. })
    ));
    // Relabeling the header for epoch 1 changes the signed header hash: the same members'
    // votes no longer verify, so a block cannot be moved between committee epochs.
    let mut relabeled = block.clone();
    relabeled.header.committee_hash = epoch1.committee_hash;
    assert_ne!(relabeled.header.hash(), block.header.hash());
    assert!(matches!(
        StumpValidator::verify_committee_quorum(&epoch1, &relabeled),
        Err(DomainError::InvalidValidatorSignature(_))
    ));
}

#[tokio::test]
async fn database_is_pinned_to_its_genesis_and_block_1_commits_to_it() {
    let s = seeds(4, 1);
    let g = genesis(&s);
    let gh = g.genesis_hash().unwrap();
    let db = TempPath::new("pinned", "redb");

    let mut cfg = NodeConfig::bridge(&db.path).with_chain_id(TESTNET);
    cfg.committee = Some(g.committee_config().unwrap());
    cfg.genesis_hash = Some(gh);
    let node = spawn_node_actor(cfg.clone()).unwrap();
    assert_eq!(node.status().await.unwrap().tip_hash, hex::encode(gh));
    let voters: Vec<_> = s
        .iter()
        .take(3)
        .cloned()
        .enumerate()
        .map(|(i, k)| (i as u16, k))
        .collect();
    let pkg = node
        .produce_block(Some([7; 32]), vec![], voters, [0; 32], 100)
        .await
        .unwrap();
    assert_eq!(
        pkg.block.header.prev_block_hash, gh,
        "block 1 extends the genesis"
    );
    assert_eq!(
        pkg.block.header.committee_hash,
        g.committee_config().unwrap().committee_hash
    );
    node.shutdown().await;

    // Another genesis (here: another vault) on the same database is refused.
    let mut other = g.clone();
    other.vaults.clear();
    let mut cfg_other = cfg.clone();
    cfg_other.genesis_hash = Some(other.genesis_hash().unwrap());
    assert!(matches!(
        spawn_node_actor(cfg_other),
        Err(NodeError::GenesisMismatch(_))
    ));
    // So is an ad-hoc committee without the genesis.
    let mut cfg_adhoc = cfg.clone();
    cfg_adhoc.genesis_hash = None;
    assert!(matches!(
        spawn_node_actor(cfg_adhoc),
        Err(NodeError::GenesisMismatch(_))
    ));

    // Reopening with the same genesis works and keeps the chain; without any committee the
    // node falls back to the persisted genesis epoch.
    let node = spawn_node_actor(cfg.clone()).unwrap();
    assert_eq!(node.status().await.unwrap().height, 1);
    node.shutdown().await;
    let mut cfg_plain = cfg;
    cfg_plain.committee = None;
    cfg_plain.genesis_hash = None;
    let node = spawn_node_actor(cfg_plain).unwrap();
    let st = node.status().await.unwrap();
    assert_eq!(
        (st.height, st.committee_size, st.committee_quorum),
        (1, 4, 3)
    );
    node.shutdown().await;

    // A chain created without a genesis cannot be adopted by one.
    let db2 = TempPath::new("legacy", "redb");
    let node = spawn_node_actor(NodeConfig::bridge(&db2.path)).unwrap();
    node.produce_block(Some([7; 32]), vec![], vec![], [0; 32], 100)
        .await
        .unwrap();
    node.shutdown().await;
    let mut adopt = NodeConfig::bridge(&db2.path);
    adopt.genesis_hash = Some(gh);
    assert!(matches!(
        spawn_node_actor(adopt),
        Err(NodeError::GenesisMismatch(_))
    ));
}

#[test]
fn identify_protocol_version_carries_the_genesis() {
    assert_eq!(
        identify_protocol_version(TESTNET, None),
        "qtreexo/51545354/1.0.0"
    );
    let gh = [0xAB; 32];
    assert_eq!(
        identify_protocol_version(TESTNET, Some(&gh)),
        "qtreexo/51545354/abababababababab/1.0.0"
    );
}

/// Same chain id, different genesis: the identify exchange exposes the mismatch and the
/// connection is closed; a peer with the same genesis stays connected.
#[tokio::test]
async fn nodes_from_another_genesis_are_disconnected() {
    let dbs: Vec<TempPath> = (0..3)
        .map(|i| TempPath::new(&format!("p2p_{i}"), "redb"))
        .collect();
    let nodes: Vec<_> = dbs
        .iter()
        .map(|d| spawn_node_actor(NodeConfig::validator(&d.path).with_chain_id(TESTNET)).unwrap())
        .collect();
    let ga = [0x11; 32];
    let gb = [0x22; 32];
    let cfg = |genesis_hash, bootstrap: Vec<libp2p::Multiaddr>| P2pConfig {
        listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        chain_id: TESTNET,
        genesis_hash: Some(genesis_hash),
        bootstrap_peers: bootstrap,
        bootstrap_redial_secs: 0,
        ..P2pConfig::default()
    };
    let mut a = spawn_p2p(cfg(ga, vec![]), nodes[0].clone()).unwrap();
    let addr_a = tokio::time::timeout(Duration::from_secs(5), a.wait_for_listen_addr())
        .await
        .unwrap()
        .unwrap();
    let foreign = spawn_p2p(cfg(gb, vec![addr_a.clone()]), nodes[1].clone()).unwrap();
    let mut same = spawn_p2p(cfg(ga, vec![addr_a]), nodes[2].clone()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), same.wait_for_peers(1))
            .await
            .unwrap()
    );

    let mut dropped = false;
    for _ in 0..60 {
        if foreign.connected_peer_count() == 0 && a.connected_peer_count() == 1 {
            dropped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        dropped,
        "foreign-genesis peer must be dropped (foreign peers {}, A peers {})",
        foreign.connected_peer_count(),
        a.connected_peer_count()
    );
    assert_eq!(
        same.connected_peer_count(),
        1,
        "same-genesis peer stays connected"
    );
}
