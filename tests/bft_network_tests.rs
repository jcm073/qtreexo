use blockchain::adapters::bft_driver::{BftDriverConfig, spawn_bft_driver};
use blockchain::adapters::node_actor::{NodeConfig, spawn_node_actor};
use blockchain::adapters::p2p_network::{
    P2pConfig, load_or_generate_identity, multiaddr_transport_label, spawn_p2p,
};
use blockchain::domain::bft::{
    BftAction, BftEngine, BftMessage, BftStep, BftVote, VoteKind, proposer_for,
};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{
    BlockPackage, ChainTip, CommitteeConfig, DEFAULT_CHAIN_ID, Transaction, TxOut,
};
use blockchain::domain::state::StumpValidator;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Peg-In vault of the networks in these tests (deposits must pay it).
fn test_vault() -> blockchain::domain::vault::VaultDescriptor {
    use blockchain::domain::vault::{VaultDescriptor, x_only_public_key};
    VaultDescriptor {
        internal_key: x_only_public_key(&[0x31; 32]).unwrap(),
        recovery_key: x_only_public_key(&[0x32; 32]).unwrap(),
        timelock_blocks: 144,
    }
}

static BFT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(name: &str, ext: &str) -> Self {
        let id = BFT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("qtreexo_bft_{name}_{pid}_{id}.{ext}"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn build_test_candidate(
    committee: &CommitteeConfig,
    height: u64,
    prev_tip: &ChainTip,
    reward_seed: &MlDsaSecretSeed,
    timestamp: u64,
) -> BlockPackage {
    let cb = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        height,
        vec![TxOut::standard(
            5_000,
            reward_seed.public_key().to_pubkey_hash(),
        )],
    );
    let block = StumpValidator::build_candidate_block(
        &Stump::new(),
        prev_tip,
        DEFAULT_CHAIN_ID,
        committee.committee_hash,
        100,
        vec![cb],
        &[],
        &Proof::default(),
        [0u8; 32],
        timestamp,
    )
    .unwrap();
    BlockPackage {
        block,
        spent_utxos: Vec::new(),
        proof_bytes: Vec::new(),
    }
}

/// Helper that drives 4 pure `BftEngine` instances synchronously in memory.
fn pump_pure_engines(
    engines: &mut [BftEngine],
    initial: Vec<(usize, BftAction)>,
) -> Vec<(usize, BlockPackage)> {
    let mut queue: VecDeque<(usize, BftAction)> = initial.into();
    let mut commits = Vec::new();
    let mut node_tips = vec![ChainTip::default(); engines.len()];
    let mut node_stumps = vec![Stump::new(); engines.len()];

    while let Some((sender_idx, action)) = queue.pop_front() {
        match action {
            BftAction::Broadcast(msg) => {
                for (i, eng) in engines.iter_mut().enumerate() {
                    if i == sender_idx {
                        continue;
                    }
                    let out = match msg.clone() {
                        BftMessage::Proposal(p) => eng.on_proposal(*p),
                        BftMessage::Vote(v) => eng.on_vote(*v),
                        BftMessage::Equivocation(_) => Vec::new(),
                    };
                    for a in out {
                        queue.push_back((i, a));
                    }
                }
            }
            BftAction::ValidateProposal { round, package } => {
                let bh = package.block.hash();
                let is_valid = StumpValidator::validate_block_stateless(
                    &node_stumps[sender_idx],
                    &node_tips[sender_idx],
                    &CommitteeConfig::open_test(),
                    DEFAULT_CHAIN_ID,
                    100,
                    &package.block,
                    &package.spent_utxos,
                    &Proof::default(),
                )
                .is_ok();
                for a in engines[sender_idx].on_proposal_validated(round, bh, is_valid) {
                    queue.push_back((sender_idx, a));
                }
            }
            BftAction::CommitBlock(pkg) => {
                // Verify committed block satisfies full BFT quorum statelessly for this node!
                let tr = StumpValidator::validate_block_stateless(
                    &node_stumps[sender_idx],
                    &node_tips[sender_idx],
                    engines[sender_idx].committee(),
                    DEFAULT_CHAIN_ID,
                    100,
                    &pkg.block,
                    &pkg.spent_utxos,
                    &Proof::default(),
                )
                .expect("committed BFT block must validate statelessly");
                node_tips[sender_idx] = tr.new_tip;
                node_stumps[sender_idx] = tr.new_stump;
                commits.push((sender_idx, pkg));
            }
            BftAction::EquivocationDetected(_) => {}
        }
    }

    commits
}

#[test]
fn bft_engine_quorum_rotation_and_commit_produces_valid_block() {
    let seeds: Vec<MlDsaSecretSeed> = (1u8..=4)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks).unwrap();

    // Round-robin proposer rotation check
    assert_eq!(proposer_for(&committee, 1, 0), Some(1));
    assert_eq!(proposer_for(&committee, 1, 1), Some(2));
    assert_eq!(proposer_for(&committee, 2, 0), Some(2));

    let mut engines: Vec<BftEngine> = (0u16..4)
        .map(|i| {
            BftEngine::new(
                DEFAULT_CHAIN_ID,
                committee.clone(),
                Some((i, seeds[i as usize].clone())),
                1,
            )
        })
        .collect();

    let candidate = build_test_candidate(&committee, 1, &ChainTip::default(), &seeds[1], 1_000);
    let proposer = proposer_for(&committee, 1, 0).unwrap() as usize;
    let initial: Vec<(usize, BftAction)> = engines[proposer]
        .propose_local(candidate)
        .into_iter()
        .map(|a| (proposer, a))
        .collect();

    let commits = pump_pure_engines(&mut engines, initial);
    assert_eq!(commits.len(), 4, "all 4 validators must commit height 1");
    for (_, pkg) in &commits {
        assert_eq!(pkg.block.header.height, 1);
        assert_eq!(
            pkg.block.committee_votes.len(),
            3,
            "exactly the quorum of votes"
        );
    }

    // Advance all engines to height 2 -> proposer rotates to validator 2!
    let tip1 = ChainTip {
        height: 1,
        tip_hash: commits[0].1.block.hash(),
        tip_timestamp: commits[0].1.block.header.timestamp,
        l1_anchor_height: commits[0].1.block.header.l1_anchor_height,
    };
    for e in &mut engines {
        e.advance_to_height(1);
        assert_eq!(e.height(), 2);
        assert_eq!(e.round(), 0);
        assert_eq!(e.step(), BftStep::Propose);
    }
    assert_eq!(proposer_for(&committee, 2, 0), Some(2));
    assert!(engines[2].is_local_proposer());
    let _cand2 = build_test_candidate(&committee, 2, &tip1, &seeds[2], 1_005);
}

#[test]
fn bft_engine_timeout_view_change_and_safety_lock() {
    let seeds: Vec<MlDsaSecretSeed> = (1u8..=4)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks).unwrap();

    // Only validators 0, 2, 3 are online; validator 1 (proposer for height 1, round 0) is offline!
    let mut engines: Vec<BftEngine> = vec![
        BftEngine::new(
            DEFAULT_CHAIN_ID,
            committee.clone(),
            Some((0, seeds[0].clone())),
            1,
        ),
        BftEngine::new(
            DEFAULT_CHAIN_ID,
            committee.clone(),
            Some((1, seeds[1].clone())),
            1,
        ),
        BftEngine::new(
            DEFAULT_CHAIN_ID,
            committee.clone(),
            Some((2, seeds[2].clone())),
            1,
        ),
        BftEngine::new(
            DEFAULT_CHAIN_ID,
            committee.clone(),
            Some((3, seeds[3].clone())),
            1,
        ),
    ];

    // Online validators 0, 2, 3 hit Propose timeout in round 0 -> Nil Prevotes -> Nil Polka -> Nil Precommits -> auto view-change to round 1!
    let mut timeout_actions = Vec::new();
    for i in [0usize, 2, 3] {
        for a in engines[i].on_timeout() {
            timeout_actions.push((i, a));
        }
    }
    let commits_r0 = pump_pure_engines(&mut engines, timeout_actions);
    assert!(commits_r0.is_empty());
    assert_eq!(engines[0].round(), 1);
    assert_eq!(engines[2].round(), 1);
    assert_eq!(engines[3].round(), 1);
    assert_eq!(engines[0].step(), BftStep::Propose);

    // Round 1 proposer is (1 + 1) % 4 = 2 (online!). Validator 2 proposes & commits!
    assert!(engines[2].is_local_proposer());
    let cand_r1 = build_test_candidate(&committee, 1, &ChainTip::default(), &seeds[2], 1_001);
    let actions_r1: Vec<(usize, BftAction)> = engines[2]
        .propose_local(cand_r1)
        .into_iter()
        .map(|a| (2, a))
        .collect();
    let commits_r1 = pump_pure_engines(&mut engines, actions_r1);
    assert!(!commits_r1.is_empty());
    assert_eq!(commits_r1[0].1.block.header.height, 1);

    // Safety lock test: if validator 0 locked on block A in round 0, it will refuse to prevote conflicting block B
    // in round 1 if block B has valid_round = None!
    let mut lock_engine = BftEngine::new(
        DEFAULT_CHAIN_ID,
        committee.clone(),
        Some((0, seeds[0].clone())),
        1,
    );
    let pkg_a = build_test_candidate(&committee, 1, &ChainTip::default(), &seeds[1], 2_000);
    let bh_a = pkg_a.block.hash();
    let prop_a = blockchain::domain::bft::BftProposal::sign(
        DEFAULT_CHAIN_ID,
        &committee.committee_hash,
        1,
        0,
        1,
        None,
        pkg_a,
        &seeds[1],
    );
    let _ = lock_engine.on_proposal(prop_a);
    let _ = lock_engine.on_proposal_validated(0, bh_a, true);
    // Feed 3 Prevotes for A in round 0 -> lock_engine locks on A!
    for v_idx in [1u16, 2, 3] {
        let v = BftVote::sign(
            DEFAULT_CHAIN_ID,
            &committee.committee_hash,
            1,
            0,
            VoteKind::Prevote,
            v_idx,
            Some(bh_a),
            &seeds[v_idx as usize],
        );
        let _ = lock_engine.on_vote(v);
    }
    assert_eq!(lock_engine.step(), BftStep::Precommit);
    assert_eq!(
        lock_engine.locked_or_valid_package().unwrap().block.hash(),
        bh_a
    );

    // Timeout to round 1, then receive conflicting block B with valid_round = None -> must prevote None (nil)!
    let _ = lock_engine.on_timeout();
    assert_eq!(lock_engine.round(), 1);
    let pkg_b = build_test_candidate(&committee, 1, &ChainTip::default(), &seeds[2], 2_999);
    let bh_b = pkg_b.block.hash();
    assert_ne!(bh_a, bh_b);
    let prop_b = blockchain::domain::bft::BftProposal::sign(
        DEFAULT_CHAIN_ID,
        &committee.committee_hash,
        1,
        1,
        2,
        None,
        pkg_b,
        &seeds[2],
    );
    let _ = lock_engine.on_proposal(prop_b);
    let out_b = lock_engine.on_proposal_validated(1, bh_b, true);
    let prevote_nil_emitted = out_b.iter().any(|a| {
        matches!(
            a,
            BftAction::Broadcast(BftMessage::Vote(v))
                if v.kind == VoteKind::Prevote && v.round == 1 && v.block_hash.is_none()
        )
    });
    assert!(
        prevote_nil_emitted,
        "locked validator must NOT prevote conflicting block B without higher valid_round"
    );
}

#[test]
fn bft_engine_detects_byzantine_equivocation() {
    let seeds: Vec<MlDsaSecretSeed> = (1u8..=4)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks).unwrap();

    let mut observer = BftEngine::new(
        DEFAULT_CHAIN_ID,
        committee.clone(),
        Some((0, seeds[0].clone())),
        1,
    );
    let v_a = BftVote::sign(
        DEFAULT_CHAIN_ID,
        &committee.committee_hash,
        1,
        0,
        VoteKind::Prevote,
        2,
        Some([0xAA; 32]),
        &seeds[2],
    );
    let v_b = BftVote::sign(
        DEFAULT_CHAIN_ID,
        &committee.committee_hash,
        1,
        0,
        VoteKind::Prevote,
        2,
        Some([0xBB; 32]),
        &seeds[2],
    );

    assert!(observer.on_vote(v_a).is_empty());
    let actions = observer.on_vote(v_b);
    let ev = actions.iter().find_map(|a| match a {
        BftAction::EquivocationDetected(ev) => Some((**ev).clone()),
        _ => None,
    });
    let ev = ev.expect("equivocation must be detected on conflicting vote");
    assert_eq!(ev.validator_index, 2);
    assert_eq!(ev.height, 1);
    assert_eq!(ev.round, 0);
    ev.verify(&committee, DEFAULT_CHAIN_ID)
        .expect("cryptographic equivocation evidence must verify");
    assert_eq!(observer.equivocations().len(), 1);
}

#[tokio::test]
async fn persistent_peer_id_and_unicast_request_response_sync() {
    let id_file = TempPath::new("peer_id", "key");
    let db_a = TempPath::new("sync_a", "redb");
    let db_b = TempPath::new("sync_b", "redb");

    let node_a = spawn_node_actor(NodeConfig::bridge(&db_a.path)).unwrap();
    let node_b = spawn_node_actor(NodeConfig::validator(&db_b.path)).unwrap();

    // Start A with persistent identity, stop it, and restart with same file -> identical PeerId!
    let p2p_a1 = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![],
            kem_secret: None,
            identity_path: Some(id_file.path.clone()),
            ..P2pConfig::default()
        },
        node_a.clone(),
    )
    .unwrap();
    let first_peer_id = p2p_a1.peer_id;
    p2p_a1.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![],
            kem_secret: None,
            identity_path: Some(id_file.path.clone()),
            ..P2pConfig::default()
        },
        node_a.clone(),
    )
    .unwrap();
    assert_eq!(
        p2p_a.peer_id, first_peer_id,
        "PeerId must persist across restarts"
    );
    let addr_a = tokio::time::timeout(Duration::from_secs(5), p2p_a.wait_for_listen_addr())
        .await
        .unwrap()
        .unwrap();

    // Node A mines 3 blocks BEFORE Node B connects
    for _ in 0..3 {
        node_a
            .produce_block(Some([0x55; 32]), vec![], vec![], [0u8; 32], 10)
            .await
            .unwrap();
    }
    assert_eq!(node_a.status().await.unwrap().height, 3);

    // Node B connects and requests unicast sync via libp2p::request_response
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
    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_b.wait_for_peers(1))
            .await
            .unwrap()
    );

    p2p_b.request_sync(1, 64).await.unwrap();

    let mut synced = false;
    for _ in 0..30 {
        if node_b.status().await.unwrap().height == 3 {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        synced,
        "Node B must sync all 3 blocks via unicast request_response"
    );
    assert_eq!(
        node_b.status().await.unwrap().tip_hash,
        node_a.status().await.unwrap().tip_hash
    );

    p2p_a.shutdown();
    p2p_b.shutdown();
    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn live_four_node_bft_network_consensus_and_crash_view_change() {
    let seeds: Vec<MlDsaSecretSeed> = (10u8..14)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks.clone()).unwrap();

    let dbs: Vec<TempPath> = (0..4)
        .map(|i| TempPath::new(&format!("live_{i}"), "redb"))
        .collect();

    // Node 0 is Bridge; Nodes 1, 2, 3 are 100% Stateless Validators!
    let mut nodes = Vec::new();
    for (i, db) in dbs.iter().enumerate() {
        let mut cfg = if i == 0 {
            NodeConfig::bridge(&db.path)
        } else {
            NodeConfig::validator(&db.path)
        };
        cfg.committee = Some(committee.clone());
        nodes.push(spawn_node_actor(cfg).unwrap());
    }

    // Full mesh P2P across the 4 nodes
    let mut p2ps = Vec::new();
    let mut addrs = Vec::new();
    for node in &nodes {
        let mut p2p = spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                bootstrap_peers: addrs.clone(),
                kem_secret: None,
                identity_path: None,
                ..P2pConfig::default()
            },
            node.clone(),
        )
        .unwrap();
        let addr = tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_listen_addr())
            .await
            .unwrap()
            .unwrap();
        addrs.push(addr);
        p2ps.push(p2p);
    }

    // Wait until every node is connected to all 3 peers + short gossipsub mesh warm-up
    for p2p in &mut p2ps {
        assert!(
            tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_peers(3))
                .await
                .unwrap(),
            "all 4 BFT nodes must mesh"
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Spawn live BFT drivers with fast test timers
    let mut drivers = Vec::new();
    for i in 0..4 {
        let mut bft_cfg = BftDriverConfig::new(
            DEFAULT_CHAIN_ID,
            committee.clone(),
            Some((i as u16, seeds[i].clone())),
        );
        bft_cfg.reward_to = Some(pks[i].to_pubkey_hash());
        bft_cfg.propose_interval_ms = 120;
        bft_cfg.base_timeout_ms = 600;
        bft_cfg.max_timeout_ms = 2_400;
        drivers.push(
            spawn_bft_driver(bft_cfg, nodes[i].clone(), p2ps[i].clone())
                .await
                .unwrap(),
        );
    }

    // Phase A: All 4 nodes autonomously reach height >= 3 via distributed BFT!
    let mut reached_h3 = false;
    for _ in 0..100 {
        let mut min_h = u64::MAX;
        for n in &nodes {
            min_h = min_h.min(n.status().await.unwrap().height);
        }
        if min_h >= 3 {
            reached_h3 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        reached_h3,
        "4-node BFT network must autonomously finalize >= 3 blocks"
    );

    // Verify block 1..=3 consistency and stateless validator invariant (utxo_count == 0)
    let tip_at_3 = nodes[0].get_block_package(3).await.unwrap().unwrap();
    assert!(tip_at_3.block.committee_votes.len() >= 3);
    for (i, n) in nodes.iter().enumerate() {
        let pkg_3 = n.get_block_package(3).await.unwrap().unwrap();
        assert_eq!(pkg_3.block.hash(), tip_at_3.block.hash());
        if i > 0 {
            assert_eq!(
                n.status().await.unwrap().utxo_count,
                0,
                "stateless validator {i} must store 0 UTXOs"
            );
        }
    }

    // Phase B: Crash fault tolerance — shut down Validator 3 (f = 1), remaining 3/4 nodes
    // must survive view-changes past Validator 3's proposer turn and advance >= 2 more heights!
    let h_before_crash = {
        let mut min_h = u64::MAX;
        for n in &nodes[0..3] {
            min_h = min_h.min(n.status().await.unwrap().height);
        }
        min_h
    };
    drivers.pop().unwrap().shutdown();
    p2ps.pop().unwrap().shutdown();
    nodes.pop().unwrap().shutdown().await;

    let target_after_crash = h_before_crash + 2;
    let mut advanced = false;
    for _ in 0..120 {
        let mut min_h = u64::MAX;
        for n in &nodes {
            min_h = min_h.min(n.status().await.unwrap().height);
        }
        if min_h >= target_after_crash {
            advanced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        advanced,
        "remaining 3/4 BFT nodes must advance past crashed validator via automatic view-change"
    );

    let ref_pkg = nodes[0]
        .get_block_package(target_after_crash)
        .await
        .unwrap()
        .unwrap();
    for n in &nodes[1..3] {
        let got = n
            .get_block_package(target_after_crash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.block.hash(), ref_pkg.block.hash());
    }

    for d in drivers {
        d.shutdown();
    }
    for p in p2ps {
        p.shutdown();
    }
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn live_four_node_bft_consensus_over_quic_v1() {
    let seeds: Vec<MlDsaSecretSeed> = (20u8..24)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks.clone()).unwrap();

    let dbs: Vec<TempPath> = (0..4)
        .map(|i| TempPath::new(&format!("quic_bft_{i}"), "redb"))
        .collect();

    let mut nodes = Vec::new();
    for (i, db) in dbs.iter().enumerate() {
        let mut cfg = if i == 0 {
            NodeConfig::bridge(&db.path)
        } else {
            NodeConfig::validator(&db.path)
        };
        cfg.committee = Some(committee.clone());
        nodes.push(spawn_node_actor(cfg).unwrap());
    }

    let mut p2ps = Vec::new();
    let mut addrs = Vec::new();
    for node in &nodes {
        let mut p2p = spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
                bootstrap_peers: addrs.clone(),
                ..P2pConfig::default()
            },
            node.clone(),
        )
        .unwrap();
        let addr = tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_listen_addr())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(multiaddr_transport_label(&addr), "quic");
        addrs.push(addr);
        p2ps.push(p2p);
    }

    for p2p in &mut p2ps {
        assert!(
            tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_peers(3))
                .await
                .unwrap(),
            "all 4 BFT nodes must mesh over QUIC-v1"
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut drivers = Vec::new();
    for i in 0..4 {
        let mut bft_cfg = BftDriverConfig::new(
            DEFAULT_CHAIN_ID,
            committee.clone(),
            Some((i as u16, seeds[i].clone())),
        );
        bft_cfg.reward_to = Some(pks[i].to_pubkey_hash());
        bft_cfg.propose_interval_ms = 120;
        bft_cfg.base_timeout_ms = 600;
        bft_cfg.max_timeout_ms = 2_400;
        drivers.push(
            spawn_bft_driver(bft_cfg, nodes[i].clone(), p2ps[i].clone())
                .await
                .unwrap(),
        );
    }

    let mut reached_h3 = false;
    for _ in 0..100 {
        let mut min_h = u64::MAX;
        for n in &nodes {
            min_h = min_h.min(n.status().await.unwrap().height);
        }
        if min_h >= 3 {
            reached_h3 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        reached_h3,
        "4-node BFT network over QUIC-v1 must autonomously finalize >= 3 blocks"
    );

    let tip_at_3 = nodes[0].get_block_package(3).await.unwrap().unwrap();
    assert!(tip_at_3.block.committee_votes.len() >= 3);
    for (i, n) in nodes.iter().enumerate() {
        let pkg_3 = n.get_block_package(3).await.unwrap().unwrap();
        assert_eq!(pkg_3.block.hash(), tip_at_3.block.hash());
        if i > 0 {
            assert_eq!(
                n.status().await.unwrap().utxo_count,
                0,
                "stateless validator {i} must store 0 UTXOs"
            );
        }
    }

    for d in drivers {
        d.shutdown();
    }
    for p in p2ps {
        p.shutdown();
    }
    for n in nodes {
        n.shutdown().await;
    }
}

/// Stateless validators hold no UTXO set or mempool, so on their own they can only propose
/// coinbase-only blocks. A non-voting Bridge acting as block builder must get a matured L1
/// Peg-In into a block *proposed by a validator* (via `SyncRequest::BuildCandidate`).
#[tokio::test]
async fn stateless_proposers_include_bridge_built_pegin() {
    use blockchain::adapters::l1_settlement::StaticL1Settlement;
    use blockchain::domain::model::BitcoinL1Origin;
    use blockchain::ports::settlement::ObservedL1PegIn;
    use std::sync::Arc;

    let seeds: Vec<MlDsaSecretSeed> = (40u8..44)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks.clone()).unwrap();

    // Deposit confirmed at L1 height 100 matures at 106: not yet mature at the initial tip.
    let recipient = [0xAB; 32];
    let pegin = ObservedL1PegIn {
        origin: BitcoinL1Origin {
            l1_txid: [0x77; 32],
            l1_vout: 1,
            l1_block_height: 100,
        },
        amount_sats: 50_000,
        recipient_pk_hash: recipient,
        vault_script: test_vault().script_pubkey().unwrap(),
    };

    // Node 0: non-voting Bridge; nodes 1..=4: stateless validators 0..=3.
    let dbs: Vec<TempPath> = (0..5)
        .map(|i| TempPath::new(&format!("builder_{i}"), "redb"))
        .collect();
    let mut nodes = Vec::new();
    let mut l1s = Vec::new();
    for (i, db) in dbs.iter().enumerate() {
        let mut cfg = if i == 0 {
            NodeConfig::bridge(&db.path)
        } else {
            NodeConfig::validator(&db.path)
        };
        cfg.committee = Some(committee.clone());
        cfg.vault = Some(test_vault());
        let l1 = Arc::new(StaticL1Settlement::new(100));
        l1.register_pegin(pegin.clone());
        cfg.l1_settlement = l1.clone();
        l1s.push(l1);
        nodes.push(spawn_node_actor(cfg).unwrap());
    }

    // Identities up front: the Bridge only builds candidates for the committee's PeerIds.
    let id_files: Vec<TempPath> = (0..5)
        .map(|i| TempPath::new(&format!("builder_id_{i}"), "key"))
        .collect();
    let peer_ids: Vec<_> = id_files
        .iter()
        .map(|f| {
            load_or_generate_identity(&f.path)
                .unwrap()
                .public()
                .to_peer_id()
        })
        .collect();

    let mut p2ps = Vec::new();
    let mut addrs = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let mut p2p = spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                bootstrap_peers: addrs.clone(),
                identity_path: Some(id_files[i].path.clone()),
                block_builder_clients: if i == 0 {
                    peer_ids[1..].to_vec()
                } else {
                    Vec::new()
                },
                ..P2pConfig::default()
            },
            node.clone(),
        )
        .unwrap();
        let addr = tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_listen_addr())
            .await
            .unwrap()
            .unwrap();
        addrs.push(addr);
        p2ps.push(p2p);
    }
    for p2p in &mut p2ps {
        assert!(
            tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_peers(4))
                .await
                .unwrap(),
            "all 5 nodes must mesh"
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut drivers = Vec::new();
    for v in 0..4usize {
        let mut bft_cfg = BftDriverConfig::new(
            DEFAULT_CHAIN_ID,
            committee.clone(),
            Some((v as u16, seeds[v].clone())),
        );
        bft_cfg.reward_to = Some(pks[v].to_pubkey_hash());
        bft_cfg.propose_interval_ms = 150;
        bft_cfg.base_timeout_ms = 1_500;
        bft_cfg.max_timeout_ms = 6_000;
        bft_cfg.block_builder_timeout_ms = 800;
        bft_cfg.block_builders = vec![p2ps[0].peer_id];
        drivers.push(
            spawn_bft_driver(bft_cfg, nodes[v + 1].clone(), p2ps[v + 1].clone())
                .await
                .unwrap(),
        );
    }

    async fn min_height(nodes: &[blockchain::adapters::node_actor::NodeHandle]) -> u64 {
        let mut m = u64::MAX;
        for n in nodes {
            m = m.min(n.status().await.unwrap().height);
        }
        m
    }

    // Phase A: the chain advances before the deposit matures.
    let mut ok = false;
    for _ in 0..150 {
        if min_height(&nodes).await >= 2 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        ok,
        "BFT network with a non-voting Bridge must finalize blocks"
    );
    assert_eq!(nodes[0].get_balance(recipient).await.unwrap().confirmed, 0);

    // Phase B: L1 advances past maturity on every node; the next block must mint the Peg-In.
    for l1 in &l1s {
        l1.set_height(110);
    }
    let mut minted = false;
    for _ in 0..200 {
        if nodes[0].get_balance(recipient).await.unwrap().confirmed == 50_000 {
            minted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        minted,
        "a matured Peg-In must be minted in a block proposed by a stateless validator"
    );

    // The Peg-In block was proposed by a validator (votes from the committee) and every
    // node agrees on it; validators still store zero UTXOs.
    let tip = nodes[0].status().await.unwrap().height;
    let mut pegin_height = None;
    for h in 1..=tip {
        let pkg = nodes[0].get_block_package(h).await.unwrap().unwrap();
        if pkg.block.transactions.iter().any(|tx| tx.is_pegin()) {
            assert!(pkg.block.committee_votes.len() >= 3);
            pegin_height = Some(h);
            break;
        }
    }
    let pegin_height = pegin_height.expect("Peg-In transaction must be on chain");
    let mut agreed = false;
    for _ in 0..100 {
        if min_height(&nodes).await >= pegin_height {
            agreed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(agreed, "all nodes must reach the Peg-In block");
    let reference = nodes[0]
        .get_block_package(pegin_height)
        .await
        .unwrap()
        .unwrap()
        .block
        .hash();
    for n in &nodes[1..] {
        let got = n.get_block_package(pegin_height).await.unwrap().unwrap();
        assert_eq!(got.block.hash(), reference);
        assert_eq!(n.status().await.unwrap().utxo_count, 0);
    }

    for d in drivers {
        d.shutdown();
    }
    for p in p2ps {
        p.shutdown();
    }
    for n in nodes {
        n.shutdown().await;
    }
}

/// Anti-censorship guards on the stateless proposer side:
/// - a candidate that advances the L1 window but omits a matured Peg-In is flagged,
/// - the proposer's own fallback block never advances the L1 window, so a deposit missed
///   while no builder answered stays mintable in a later block.
#[tokio::test]
async fn proposer_flags_censored_pegins_and_fallback_keeps_l1_window() {
    use blockchain::adapters::l1_settlement::StaticL1Settlement;
    use blockchain::domain::model::BitcoinL1Origin;
    use blockchain::ports::settlement::ObservedL1PegIn;
    use std::sync::Arc;

    let origin = BitcoinL1Origin {
        l1_txid: [0x55; 32],
        l1_vout: 0,
        l1_block_height: 100,
    };
    let l1 = Arc::new(StaticL1Settlement::new(110)); // deposit matured at 106
    l1.register_pegin(ObservedL1PegIn {
        origin: origin.clone(),
        amount_sats: 21_000,
        recipient_pk_hash: [0xCD; 32],
        vault_script: test_vault().script_pubkey().unwrap(),
    });
    let db = TempPath::new("censor", "redb");
    let mut cfg = NodeConfig::validator(&db.path);
    cfg.vault = Some(test_vault());
    cfg.l1_settlement = l1;
    let node = spawn_node_actor(cfg).unwrap();

    // Builder-style candidate claiming L1 height 110 without the Peg-In: censored.
    let seed = MlDsaSecretSeed::from_bytes(&[9; 32]).unwrap();
    let cb = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        1,
        vec![TxOut::standard(5_000, seed.public_key().to_pubkey_hash())],
    );
    let block = StumpValidator::build_candidate_block(
        &Stump::new(),
        &ChainTip::default(),
        DEFAULT_CHAIN_ID,
        CommitteeConfig::open_test().committee_hash,
        110,
        vec![cb],
        &[],
        &Proof::default(),
        [0u8; 32],
        1_000,
    )
    .unwrap();
    let censored = BlockPackage {
        block,
        spent_utxos: Vec::new(),
        proof_bytes: Vec::new(),
    };
    assert_eq!(
        node.missing_matured_pegins(censored).await.unwrap(),
        Some(vec![origin]),
        "a candidate omitting a matured Peg-In in its L1 window must be flagged"
    );

    // The stateless fallback block keeps the parent's L1 height (genesis: 0) and so
    // leaves the deposit's window open; it also omits nothing within that window.
    let own = node
        .build_candidate_package(Some([0xEE; 32]), [0u8; 32], 100)
        .await
        .unwrap();
    assert_eq!(own.block.header.l1_anchor_height, 0);
    assert_eq!(
        node.missing_matured_pegins(own).await.unwrap(),
        Some(Vec::new())
    );

    node.shutdown().await;
}

/// R0 of COMMITTEE_ROTATION.md: BFT digests are chain-scoped. Nil votes used to be identical
/// on every network, so a validator reusing its key on a testnet could have a nil vote replayed
/// on mainnet and combined with its real vote into forged equivocation evidence.
#[test]
fn bft_votes_and_proposals_are_chain_scoped() {
    let seeds: Vec<MlDsaSecretSeed> = (0..4u8)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i + 1; 32]).unwrap())
        .collect();
    let committee = CommitteeConfig::bft(seeds.iter().map(|s| s.public_key()).collect()).unwrap();
    let testnet = 0x5154_5354;

    for kind in [VoteKind::Prevote, VoteKind::Precommit] {
        let nil = BftVote::sign(
            testnet,
            &committee.committee_hash,
            7,
            0,
            kind,
            1,
            None,
            &seeds[1],
        );
        nil.verify(&committee, testnet)
            .expect("valid on the network it was signed for");
        assert!(
            nil.verify(&committee, DEFAULT_CHAIN_ID).is_err(),
            "{kind:?} nil vote must not verify on another network"
        );
    }

    // Two votes of the same validator at the same (height, round, kind), one per network,
    // are not equivocation evidence on either network.
    let real = BftVote::sign(
        DEFAULT_CHAIN_ID,
        &committee.committee_hash,
        7,
        0,
        VoteKind::Prevote,
        1,
        Some([0xAA; 32]),
        &seeds[1],
    );
    let replayed = BftVote::sign(
        testnet,
        &committee.committee_hash,
        7,
        0,
        VoteKind::Prevote,
        1,
        None,
        &seeds[1],
    );
    let forged = blockchain::domain::bft::EquivocationEvidence {
        height: 7,
        round: 0,
        kind: VoteKind::Prevote,
        validator_index: 1,
        vote_a: real,
        vote_b: replayed,
    };
    assert!(forged.verify(&committee, DEFAULT_CHAIN_ID).is_err());

    // A proposal whose block belongs to another network is rejected even if correctly signed.
    let engine = BftEngine::new(DEFAULT_CHAIN_ID, committee.clone(), None, 1);
    assert_eq!(engine.chain_id(), DEFAULT_CHAIN_ID);
    let pkg = BlockPackage {
        block: blockchain::domain::model::Block {
            header: blockchain::domain::model::BlockHeader {
                chain_id: testnet,
                committee_hash: committee.committee_hash,
                committee_update_hash: [0; 32],
                vault_update_hash: [0u8; 32],
                height: 1,
                prev_block_hash: [0; 32],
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
        },
        spent_utxos: Vec::new(),
        proof_bytes: Vec::new(),
    };
    // Height 1, round 0 -> proposer index 1.
    let proposal = blockchain::domain::bft::BftProposal::sign(
        testnet,
        &committee.committee_hash,
        1,
        0,
        1,
        None,
        pkg,
        &seeds[1],
    );
    proposal
        .verify(&committee, testnet)
        .expect("valid on its own network");
    assert!(matches!(
        proposal.verify(&committee, DEFAULT_CHAIN_ID),
        Err(blockchain::domain::error::DomainError::InvalidChainId { .. })
    ));
}

/// A node that receives all N precommits before it finishes validating the proposal commits
/// with exactly the quorum (lowest indices), not every signature it collected.
#[test]
fn late_committing_engine_keeps_exactly_a_quorum_of_votes() {
    let seeds: Vec<MlDsaSecretSeed> = (1u8..=4)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let committee = CommitteeConfig::bft(seeds.iter().map(|s| s.public_key()).collect()).unwrap();
    let mut observer = BftEngine::new(DEFAULT_CHAIN_ID, committee.clone(), None, 1);

    let pkg = build_test_candidate(&committee, 1, &ChainTip::default(), &seeds[1], 3_000);
    let bh = pkg.block.hash();
    let proposal = blockchain::domain::bft::BftProposal::sign(
        DEFAULT_CHAIN_ID,
        &committee.committee_hash,
        1,
        0,
        1,
        None,
        pkg,
        &seeds[1],
    );
    let _ = observer.on_proposal(proposal);

    // All four precommits arrive while validation is still pending: no commit yet.
    for idx in 0u16..4 {
        let v = BftVote::sign(
            DEFAULT_CHAIN_ID,
            &committee.committee_hash,
            1,
            0,
            VoteKind::Precommit,
            idx,
            Some(bh),
            &seeds[idx as usize],
        );
        let early = observer.on_vote(v);
        assert!(!early.iter().any(|a| matches!(a, BftAction::CommitBlock(_))));
    }

    let committed = observer
        .on_proposal_validated(0, bh, true)
        .into_iter()
        .find_map(|a| match a {
            BftAction::CommitBlock(pkg) => Some(pkg),
            _ => None,
        })
        .expect("validation completes the commit");
    let indices: Vec<u16> = committed
        .block
        .committee_votes
        .iter()
        .map(|v| v.validator_index)
        .collect();
    assert_eq!(indices, vec![0, 1, 2], "quorum of 3, lowest indices first");
}

/// Minimum height across `nodes`.
async fn min_height(nodes: &[blockchain::adapters::node_actor::NodeHandle]) -> u64 {
    let mut min_h = u64::MAX;
    for n in nodes {
        min_h = min_h.min(n.status().await.unwrap().height);
    }
    min_h
}

/// R2/R3 end to end: a 1-of-4 key swap is approved, gossiped, included by the builder and
/// activated `activation_delay` blocks later; the joining validator then votes (proved by
/// stopping two old members), and the scheduled epoch survives restarts and is removed by
/// rolling back the block that scheduled it.
// Five nodes verify ML-DSA in debug builds: spread them over worker threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_bft_committee_key_swap_activates_and_new_member_votes() {
    use blockchain::adapters::peer_identity::sign_with_peer_identity;
    use blockchain::domain::model::{CommitteeEpoch, CommitteeMember};
    use blockchain::domain::rotation::{
        CommitteeUpdate, MIN_ACTIVATION_DELAY, PossessionProof, RotationParams,
    };

    const SPARE: usize = 4;
    let seeds: Vec<MlDsaSecretSeed> = (40u8..45)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let ids: Vec<TempPath> = (0..5)
        .map(|i| TempPath::new(&format!("rot_id_{i}"), "key"))
        .collect();
    let keypairs: Vec<_> = ids
        .iter()
        .map(|f| load_or_generate_identity(&f.path).unwrap())
        .collect();
    let member = |i: usize| CommitteeMember {
        ml_dsa_pk: seeds[i].public_key(),
        p2p_peer_id: keypairs[i].public().to_peer_id().to_bytes(),
    };
    let genesis_committee = CommitteeConfig::from_epoch(
        DEFAULT_CHAIN_ID,
        CommitteeEpoch::new(0, 0, (0..4).map(member).collect()).unwrap(),
    )
    .unwrap();
    let rotation = RotationParams {
        activation_delay: MIN_ACTIVATION_DELAY,
        max_member_changes_per_update: Some(1),
    };

    let dbs: Vec<TempPath> = (0..6)
        .map(|i| TempPath::new(&format!("rot_{i}"), "redb"))
        .collect();
    let node_config = |i: usize| {
        let mut cfg = if i == 0 {
            NodeConfig::bridge(&dbs[i].path)
        } else {
            NodeConfig::validator(&dbs[i].path)
        };
        cfg.committee = Some(genesis_committee.clone());
        cfg.rotation = rotation;
        cfg
    };
    // Node 0 is the Bridge (builder) and validator 0; node 4 is the spare validator.
    let mut nodes: Vec<_> = (0..5)
        .map(|i| spawn_node_actor(node_config(i)).unwrap())
        .collect();
    let schedule = nodes[0].committee_schedule().await.unwrap();

    let mut p2ps = Vec::new();
    let mut addrs = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let mut p2p = spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                bootstrap_peers: addrs.clone(),
                identity_path: Some(ids[i].path.clone()),
                bft_committee: Some(schedule.clone()),
                committee_horizon: rotation.activation_delay,
                ..P2pConfig::default()
            },
            node.clone(),
        )
        .unwrap();
        let addr = tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_listen_addr())
            .await
            .unwrap()
            .unwrap();
        addrs.push(addr);
        p2ps.push(p2p);
    }
    for p2p in &mut p2ps {
        assert!(
            tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_peers(4))
                .await
                .unwrap(),
            "all 5 nodes must mesh"
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut drivers = Vec::new();
    for i in 0..5 {
        // The driver derives each node's committee index from its key; the spare is an
        // observer until its epoch activates.
        let mut cfg = BftDriverConfig::new(
            DEFAULT_CHAIN_ID,
            genesis_committee.clone(),
            Some((0, seeds[i].clone())),
        );
        cfg.propose_interval_ms = 100;
        cfg.base_timeout_ms = 600;
        cfg.max_timeout_ms = 2_400;
        // Rewards fund the Peg-Out burned after the rotation (R4 proof).
        cfg.reward_to = Some(seeds[0].public_key().to_pubkey_hash());
        drivers.push(Some(
            spawn_bft_driver(cfg, nodes[i].clone(), p2ps[i].clone())
                .await
                .unwrap(),
        ));
    }

    let mut ok = false;
    for _ in 0..100 {
        if min_height(&nodes).await >= 2 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "the genesis committee finalizes blocks");

    // Validator 3 leaves, the spare joins: possession proof + approvals by validators 0..=2.
    let tip = nodes[1].status().await.unwrap().height;
    let mut update = CommitteeUpdate {
        new_epoch: 1,
        activation_height: 0,
        valid_until_height: tip + 500,
        members: vec![member(0), member(1), member(2), member(SPARE)],
        possession_proofs: Vec::new(),
        approvals: Vec::new(),
    };
    let digest = CommitteeUpdate::possession_digest(DEFAULT_CHAIN_ID, 1, &member(SPARE));
    let (p2p_public_key, p2p_signature) =
        sign_with_peer_identity(&keypairs[SPARE], &digest).unwrap();
    update.possession_proofs.push(PossessionProof {
        member_index: 3,
        ml_dsa_signature: seeds[SPARE].sign(&digest),
        p2p_public_key,
        p2p_signature,
    });
    for seed in &seeds[..3] {
        update
            .approve(DEFAULT_CHAIN_ID, &genesis_committee, seed)
            .unwrap();
    }
    // Submitted to a stateless validator: the update reaches the builder through gossip.
    assert!(
        nodes[1]
            .submit_committee_update(update.clone())
            .await
            .unwrap()
    );
    assert!(
        !nodes[1]
            .submit_committee_update(update.clone())
            .await
            .unwrap(),
        "duplicate submissions are ignored"
    );

    // Every node schedules epoch 1 from the same block.
    let mut activation = None;
    for _ in 0..150 {
        let mut all = true;
        for n in &nodes {
            let s = n.committee_schedule().await.unwrap();
            if s.epochs().len() == 2 {
                activation = Some(s.latest().epoch().activation_height);
            } else {
                all = false;
            }
        }
        if all {
            break;
        }
        activation = None;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let activation = activation.expect("every node schedules the new committee");
    let new_committee = nodes[0]
        .committee_schedule()
        .await
        .unwrap()
        .latest()
        .clone();
    let scheduled_at = activation - rotation.activation_delay;
    let pkg = nodes[0]
        .get_block_package(scheduled_at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        pkg.block.committee_update.as_ref().map(|u| u.new_epoch),
        Some(1),
        "the update is carried by the block at activation - delay"
    );
    assert_ne!(pkg.block.header.committee_update_hash, [0u8; 32]);
    assert!(
        nodes[0].pending_committee_update().await.unwrap().is_none(),
        "included update leaves the pool"
    );

    // Wait until the new committee has signed a couple of blocks.
    let mut ok = false;
    for _ in 0..300 {
        if min_height(&nodes).await >= activation + 2 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "the chain keeps finalizing across the committee switch");
    for h in [activation - 1, activation, activation + 1] {
        let pkg = nodes[0].get_block_package(h).await.unwrap().unwrap();
        let expected = if h < activation {
            &genesis_committee
        } else {
            &new_committee
        };
        assert_eq!(pkg.block.header.committee_hash, expected.committee_hash);
        assert_eq!(pkg.block.committee_votes.len(), expected.quorum_threshold);
    }

    // R4: a Peg-Out burned under epoch 1 is provable to a verifier that only knows the
    // genesis committee, through the epoch chain built from the stored inclusion block.
    let burn = nodes[0]
        .build_and_submit_pegout(seeds[0].clone(), vec![0x51, 0x20, 0xaa], 10_000, 500, false)
        .await
        .unwrap();
    let burn_txid = burn.txid().unwrap();
    let mut receipt = None;
    for _ in 0..200 {
        let receipts = nodes[0].list_pegouts(0).await.unwrap();
        if let Some(r) = receipts.into_iter().find(|r| r.l2_txid == burn_txid) {
            receipt = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let receipt = receipt.expect("the burn is finalized");
    assert!(receipt.l2_block_height >= activation);
    let proof = nodes[0]
        .get_pegout_proof(burn_txid, 0, None, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(proof.committee, new_committee.epoch().clone());
    assert_eq!(proof.epoch_chain.len(), 1);
    assert_eq!(proof.epoch_chain[0].inclusion_header.height, scheduled_at);
    proof
        .verify(
            &genesis_committee,
            &rotation,
            DEFAULT_CHAIN_ID,
            &blockchain::adapters::peer_identity::Libp2pPeerVerifier,
        )
        .expect("verifiable from the genesis committee");
    let recent = nodes[0]
        .get_pegout_proof(burn_txid, 0, Some(1), false)
        .await
        .unwrap()
        .unwrap();
    assert!(recent.epoch_chain.is_empty());
    recent
        .verify(
            &new_committee,
            &rotation,
            DEFAULT_CHAIN_ID,
            &blockchain::adapters::peer_identity::Libp2pPeerVerifier,
        )
        .expect("verifiable from a trusted recent epoch");
    assert!(
        recent
            .verify(
                &genesis_committee,
                &rotation,
                DEFAULT_CHAIN_ID,
                &blockchain::adapters::peer_identity::Libp2pPeerVerifier,
            )
            .is_err(),
        "without the chain the genesis verifier rejects the rotated signer"
    );
    assert!(
        nodes[0]
            .get_pegout_proof(burn_txid, 0, Some(2), false)
            .await
            .is_err(),
        "from_epoch after the signer is rejected"
    );

    // Stop the departed validator 3 and the old member 2: the remaining quorum (0, 1, spare)
    // can only finalize if the spare votes.
    for i in [3usize, 2] {
        drivers[i].take().unwrap().shutdown();
    }
    let h_stop = nodes[0].status().await.unwrap().height;
    let survivors = [0usize, 1, SPARE];
    let mut ok = false;
    for _ in 0..200 {
        let mut min_h = u64::MAX;
        for &i in &survivors {
            min_h = min_h.min(nodes[i].status().await.unwrap().height);
        }
        if min_h >= h_stop + 3 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "the joining validator votes in the new committee");
    let spare_pk = seeds[SPARE].public_key();
    let pkg = nodes[0]
        .get_block_package(h_stop + 3)
        .await
        .unwrap()
        .unwrap();
    assert!(
        pkg.block
            .committee_votes
            .iter()
            .any(|v| new_committee.members[v.validator_index as usize] == spare_pk),
        "the spare's vote is in the block"
    );

    for d in drivers.into_iter().flatten() {
        d.shutdown();
    }
    for p in p2ps {
        p.shutdown();
    }

    // A fresh node replays the chain up to the scheduling block, persists the epoch across a
    // restart and drops it again when that block is rolled back.
    let replay = spawn_node_actor(node_config(5)).unwrap();
    for h in 1..=scheduled_at {
        let pkg = nodes[0].get_block_package(h).await.unwrap().unwrap();
        replay.apply_remote_block(pkg).await.unwrap();
    }
    assert_eq!(replay.committee_schedule().await.unwrap().epochs().len(), 2);
    replay.shutdown().await;
    let replay = spawn_node_actor(node_config(5)).unwrap();
    let restored = replay.committee_schedule().await.unwrap();
    assert_eq!(
        restored.epochs().len(),
        2,
        "epoch 1 persisted with its block"
    );
    assert_eq!(restored.latest(), &new_committee);
    replay.rollback_tip().await.unwrap();
    assert_eq!(
        replay.committee_schedule().await.unwrap().epochs().len(),
        1,
        "rollback removes the scheduled epoch"
    );
    replay.shutdown().await;
    let replay = spawn_node_actor(node_config(5)).unwrap();
    assert_eq!(replay.committee_schedule().await.unwrap().epochs().len(), 1);
    replay.shutdown().await;

    for n in nodes.drain(..) {
        n.shutdown().await;
    }
}
