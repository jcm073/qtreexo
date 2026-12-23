use blockchain::adapters::node_actor::{NodeConfig, NodeMode, spawn_node_actor};
use blockchain::adapters::observability::{QtreexoMetrics, render_prometheus_metrics};
use blockchain::adapters::p2p_network::{
    MAX_WIRE_DECOMPRESSED_BYTES, NetworkError, P2pConfig, TOPIC_BFT, TOPIC_TX, WireMessage,
    ZSTD_COMPRESSION_LEVEL, decode_wire_message, encode_wire_message, load_or_generate_identity,
    multiaddr_transport_label, scoped_topic, spawn_p2p, sync_protocol,
};
use blockchain::domain::bft::{BftMessage, BftVote, VoteKind};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{
    CommitteeConfig, CompactBlock, DEFAULT_CHAIN_ID, OutPoint, Transaction, TxOut, UtxoEntry,
};
use libp2p::Multiaddr;
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use prometheus::Registry;
use std::path::PathBuf;
use std::sync::Arc;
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

#[test]
fn p2p_topics_and_sync_protocol_are_scoped_by_chain_id() {
    assert_eq!(
        scoped_topic(DEFAULT_CHAIN_ID, TOPIC_TX),
        "qtreexo/42545051/tx/v1"
    );
    assert_eq!(
        scoped_topic(0x5154_5354, TOPIC_BFT),
        "qtreexo/51545354/bft/v1"
    );
    assert_eq!(scoped_topic(1, TOPIC_TX), "qtreexo/00000001/tx/v1");
    assert_eq!(
        sync_protocol(DEFAULT_CHAIN_ID).as_ref(),
        "/qtreexo/42545051/sync/1.0.0"
    );
    assert_ne!(sync_protocol(1), sync_protocol(2));
    assert!(!P2pConfig::default().enable_mdns, "mDNS must be opt-in");
    assert_eq!(P2pConfig::default().chain_id, DEFAULT_CHAIN_ID);
}

/// Two networks sharing a peer must stay isolated: B (other P2P chain id) dials A, but the
/// identify exchange reveals the foreign `protocol_version` and the connection is closed;
/// even before that, B shares no topic or sync protocol with A. C (same chain id) syncs
/// normally. B's ledger chain id matches A's on purpose, so only the P2P layer can keep
/// A's block away from B.
#[tokio::test]
async fn different_chain_ids_are_disconnected_and_never_exchange_blocks() {
    let db_a = TempDb::new("chain_iso_a");
    let db_b = TempDb::new("chain_iso_b");
    let db_c = TempDb::new("chain_iso_c");

    let seeds: Vec<MlDsaSecretSeed> = (1u8..=5)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks[0..4].to_vec()).unwrap();
    let voters = vec![
        (0u16, seeds[0].clone()),
        (1u16, seeds[1].clone()),
        (2u16, seeds[2].clone()),
    ];

    let mut cfg_a = NodeConfig::bridge(&db_a.path);
    cfg_a.committee = Some(committee.clone());
    let node_a = spawn_node_actor(cfg_a).unwrap();
    let mut cfg_b = NodeConfig::validator(&db_b.path);
    cfg_b.committee = Some(committee.clone());
    let node_b = spawn_node_actor(cfg_b).unwrap();
    let mut cfg_c = NodeConfig::validator(&db_c.path);
    cfg_c.committee = Some(committee);
    let node_c = spawn_node_actor(cfg_c).unwrap();

    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            ..P2pConfig::default()
        },
        node_a.clone(),
    )
    .unwrap();
    let addr_a = tokio::time::timeout(Duration::from_secs(5), p2p_a.wait_for_listen_addr())
        .await
        .expect("timeout addr A")
        .expect("addr A");

    let p2p_b = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![addr_a.clone()],
            chain_id: 0x5154_5354,
            // Single dial: the redial loop would otherwise reconnect every period.
            bootstrap_redial_secs: 0,
            ..P2pConfig::default()
        },
        node_b.clone(),
    )
    .unwrap();
    assert_eq!(p2p_b.chain_id(), 0x5154_5354);
    let mut p2p_c = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![addr_a],
            ..P2pConfig::default()
        },
        node_c.clone(),
    )
    .unwrap();

    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_c.wait_for_peers(1))
            .await
            .expect("timeout peers C")
    );
    tokio::time::sleep(Duration::from_millis(800)).await;

    node_a
        .produce_block(
            Some(pks[4].to_pubkey_hash()),
            vec![],
            voters,
            [0u8; 32],
            100,
        )
        .await
        .unwrap();

    let mut c_synced = false;
    for _ in 0..50 {
        if node_c.status().await.unwrap().height == 1 {
            c_synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(c_synced, "same-chain node C must receive block 1");

    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        node_b.status().await.unwrap().height,
        0,
        "node B on another chain id must never receive block 1"
    );
    let mut b_dropped = false;
    for _ in 0..50 {
        if p2p_b.connected_peer_count() == 0 && p2p_a.connected_peer_count() == 1 {
            b_dropped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        b_dropped,
        "the foreign-network connection must be closed after identify (B peers {}, A peers {})",
        p2p_b.connected_peer_count(),
        p2p_a.connected_peer_count()
    );
}

/// Phase 2 connection policy: a node with a PeerId allowlist only keeps allowlisted peers, and
/// `max_inbound_connections` caps established inbound connections.
#[tokio::test]
async fn allowlist_and_inbound_limit_reject_extra_peers() {
    let dbs: Vec<TempDb> = (0..4)
        .map(|i| TempDb::new(&format!("policy_{i}")))
        .collect();
    let ids: Vec<TempDb> = (0..4)
        .map(|i| TempDb::new(&format!("policy_id_{i}")))
        .collect();
    let peer_ids: Vec<_> = ids
        .iter()
        .map(|f| {
            load_or_generate_identity(&f.path)
                .unwrap()
                .public()
                .to_peer_id()
        })
        .collect();
    let nodes: Vec<_> = dbs
        .iter()
        .map(|db| spawn_node_actor(NodeConfig::validator(&db.path)).unwrap())
        .collect();

    // Node 0: only peer 1 allowed. Node 3: at most one inbound connection.
    let (reg_guarded, _mp_guarded, metrics_guarded) = isolated_prom_metrics();
    let (reg_capped, _mp_capped, metrics_capped) = isolated_prom_metrics();
    let mut guarded = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            identity_path: Some(ids[0].path.clone()),
            allowed_peers: vec![peer_ids[1]],
            metrics: metrics_guarded,
            ..P2pConfig::default()
        },
        nodes[0].clone(),
    )
    .unwrap();
    let guarded_addr = tokio::time::timeout(Duration::from_secs(5), guarded.wait_for_listen_addr())
        .await
        .unwrap()
        .unwrap();
    let mut capped = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            identity_path: Some(ids[3].path.clone()),
            max_inbound_connections: 1,
            metrics: metrics_capped,
            ..P2pConfig::default()
        },
        nodes[3].clone(),
    )
    .unwrap();
    let capped_addr = tokio::time::timeout(Duration::from_secs(5), capped.wait_for_listen_addr())
        .await
        .unwrap()
        .unwrap();

    let spawn_dialer = |i: usize, targets: Vec<Multiaddr>| {
        spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                identity_path: Some(ids[i].path.clone()),
                bootstrap_peers: targets,
                bootstrap_redial_secs: 0,
                ..P2pConfig::default()
            },
            nodes[i].clone(),
        )
        .unwrap()
    };
    let _allowed = spawn_dialer(1, vec![guarded_addr.clone(), capped_addr.clone()]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _stranger = spawn_dialer(2, vec![guarded_addr, capped_addr]);
    tokio::time::sleep(Duration::from_millis(1500)).await;

    assert_eq!(
        guarded.connected_peer_count(),
        1,
        "allowlisted node must keep only peer 1"
    );
    assert_eq!(
        capped.connected_peer_count(),
        1,
        "max_inbound_connections = 1 must refuse the second inbound peer"
    );

    // Phase 4: refusals by our own policy are counted, not only logged.
    let prom_guarded = render_prometheus_metrics(&reg_guarded).unwrap();
    let prom_capped = render_prometheus_metrics(&reg_capped).unwrap();
    assert!(
        prom_metric_value(
            &prom_guarded,
            "qtreexo_p2p_messages_total",
            "denied_not_allowed"
        )
        .unwrap_or(0.0)
            >= 1.0,
        "allowlist refusal must be counted:\n{prom_guarded}"
    );
    assert!(
        prom_metric_value(&prom_capped, "qtreexo_p2p_messages_total", "denied_limit")
            .unwrap_or(0.0)
            >= 1.0,
        "connection-limit refusal must be counted"
    );
}

/// Phase 4: a bootstrap that turns out to belong to another network is backed off instead of
/// being re-dialed (and disconnected again) on every redial tick.
#[tokio::test]
async fn foreign_network_bootstrap_is_backed_off() {
    let db_a = TempDb::new("backoff_a");
    let db_b = TempDb::new("backoff_b");
    let node_a = spawn_node_actor(NodeConfig::validator(&db_a.path)).unwrap();
    let node_b = spawn_node_actor(NodeConfig::validator(&db_b.path)).unwrap();

    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            ..P2pConfig::default()
        },
        node_a,
    )
    .unwrap();
    let addr_a = tokio::time::timeout(Duration::from_secs(5), p2p_a.wait_for_listen_addr())
        .await
        .unwrap()
        .unwrap();

    let (reg_b, _mp_b, metrics_b) = isolated_prom_metrics();
    let _p2p_b = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![addr_a],
            chain_id: 0x5154_5354,
            // Without the back-off this would reconnect (and be dropped again) every second.
            bootstrap_redial_secs: 1,
            metrics: metrics_b,
            ..P2pConfig::default()
        },
        node_b,
    )
    .unwrap();

    tokio::time::sleep(Duration::from_secs(5)).await;
    let prom_b = render_prometheus_metrics(&reg_b).unwrap();
    let mismatches =
        prom_metric_value(&prom_b, "qtreexo_p2p_messages_total", "chain_mismatch").unwrap_or(0.0);
    assert_eq!(
        mismatches, 1.0,
        "the foreign bootstrap must be dialed once, then backed off"
    );
}

/// Three nodes in a line (attacker -> victim -> observer) for the gossip scoring tests;
/// only the victim validates against `victim_committee`.
struct ScoreLine {
    _dbs: Vec<TempDb>,
    _ids: Vec<TempDb>,
    _meter_providers: Vec<SdkMeterProvider>,
    attacker_id: libp2p::PeerId,
    observer_id: libp2p::PeerId,
    attacker: blockchain::adapters::p2p_network::P2pHandle,
    victim: blockchain::adapters::p2p_network::P2pHandle,
    _observer: blockchain::adapters::p2p_network::P2pHandle,
    reg_victim: Registry,
    reg_observer: Registry,
}

impl ScoreLine {
    async fn start(name: &str, victim_committee: Option<CommitteeConfig>) -> Self {
        let dbs: Vec<TempDb> = (0..3)
            .map(|i| TempDb::new(&format!("{name}_{i}")))
            .collect();
        let ids: Vec<TempDb> = (0..3)
            .map(|i| TempDb::new(&format!("{name}_id_{i}")))
            .collect();
        let peer_ids: Vec<_> = ids
            .iter()
            .map(|f| {
                load_or_generate_identity(&f.path)
                    .unwrap()
                    .public()
                    .to_peer_id()
            })
            .collect();
        let nodes: Vec<_> = dbs
            .iter()
            .map(|db| spawn_node_actor(NodeConfig::validator(&db.path)).unwrap())
            .collect();

        let (reg_victim, mp_victim, metrics_victim) = isolated_prom_metrics();
        let (reg_observer, mp_observer, metrics_observer) = isolated_prom_metrics();
        let mut victim = spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                identity_path: Some(ids[1].path.clone()),
                metrics: metrics_victim,
                bft_committee: victim_committee
                    .map(blockchain::domain::rotation::CommitteeSchedule::new),
                ..P2pConfig::default()
            },
            nodes[1].clone(),
        )
        .unwrap();
        let victim_addr =
            tokio::time::timeout(Duration::from_secs(5), victim.wait_for_listen_addr())
                .await
                .unwrap()
                .unwrap();
        let observer = spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                identity_path: Some(ids[2].path.clone()),
                bootstrap_peers: vec![victim_addr.clone()],
                metrics: metrics_observer,
                ..P2pConfig::default()
            },
            nodes[2].clone(),
        )
        .unwrap();
        let attacker = spawn_p2p(
            P2pConfig {
                listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                identity_path: Some(ids[0].path.clone()),
                bootstrap_peers: vec![victim_addr],
                ..P2pConfig::default()
            },
            nodes[0].clone(),
        )
        .unwrap();

        // Wait until the victim knows both peers and their topic subscriptions have arrived.
        let mut ready = false;
        for _ in 0..50 {
            if victim.gossip_peer_score(peer_ids[0]).await.is_some()
                && victim.gossip_peer_score(peer_ids[2]).await.is_some()
                && attacker.connected_peer_count() == 1
                && observer.connected_peer_count() == 1
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(ready, "attacker and observer must connect to the victim");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let initial = victim.gossip_peer_score(peer_ids[0]).await.unwrap();
        assert!(
            initial >= 0.0,
            "fresh peer score is non-negative: {initial}"
        );

        Self {
            _dbs: dbs,
            _ids: ids,
            _meter_providers: vec![mp_victim, mp_observer],
            attacker_id: peer_ids[0],
            observer_id: peer_ids[2],
            attacker,
            victim,
            _observer: observer,
            reg_victim,
            reg_observer,
        }
    }

    async fn publish_from_attacker(&self, topic: &str, msg: WireMessage) {
        self.attacker.publish_message(topic, &msg).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Waits for the attacker to fall below the graylist threshold (-80) and checks that the
    /// honest observer kept a non-negative score.
    async fn assert_attacker_graylisted(&self) {
        let mut score = 0.0;
        for _ in 0..50 {
            score = self
                .victim
                .gossip_peer_score(self.attacker_id)
                .await
                .unwrap_or(0.0);
            if score < -80.0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            score < -80.0,
            "three rejected messages must graylist the sender, score = {score}"
        );
        let observer_score = self
            .victim
            .gossip_peer_score(self.observer_id)
            .await
            .unwrap();
        assert!(
            observer_score >= 0.0,
            "the honest observer is not penalised: {observer_score}"
        );
    }

    fn victim_count(&self, kind: &str) -> f64 {
        let prom = render_prometheus_metrics(&self.reg_victim).unwrap();
        prom_metric_value(&prom, "qtreexo_p2p_messages_total", kind).unwrap_or(0.0)
    }

    /// Gossip messages of `kind` received by the observer (only via the victim).
    async fn observer_count(&self, kind: &str) -> f64 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let prom = render_prometheus_metrics(&self.reg_observer).unwrap();
        let kind = format!("kind=\"{kind}\"");
        prom.lines()
            .filter(|l| {
                l.starts_with("qtreexo_p2p_messages_total")
                    && l.contains("direction=\"in\"")
                    && l.contains("protocol=\"gossipsub\"")
                    && l.contains(&kind)
            })
            .filter_map(|l| l.split_whitespace().last()?.parse::<f64>().ok())
            .sum()
    }
}

/// Per-topic gossipsub scoring: messages are forwarded only after validation, and a peer
/// whose messages are rejected (here: transactions published on the BFT topic) is penalised
/// by P4 until it is graylisted.
#[tokio::test]
async fn rejected_gossip_is_not_forwarded_and_graylists_the_sender() {
    let line = ScoreLine::start("score", None).await;

    // Distinct payloads: message ids are content hashes, duplicates would be dropped.
    for i in 0..3u64 {
        let tx = Transaction::coinbase(DEFAULT_CHAIN_ID, 1_000 + i, Vec::new());
        line.publish_from_attacker(TOPIC_BFT, WireMessage::NewTransaction(tx))
            .await;
    }

    line.assert_attacker_graylisted().await;
    let rejected = line.victim_count("validation_reject");
    assert!(rejected >= 3.0, "victim rejected {rejected} messages");
    assert_eq!(
        line.observer_count("tx").await,
        0.0,
        "rejected messages are never relayed to the observer"
    );
}

/// With `bft_committee` set, BFT messages are signature-checked before relay: a vote signed
/// by a committee member is relayed, votes forged with a key outside the committee are
/// dropped and graylist the sender.
#[tokio::test]
async fn forged_bft_votes_are_dropped_and_graylist_the_sender() {
    let seeds: Vec<MlDsaSecretSeed> = (1..=4u8)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let committee = CommitteeConfig::bft(seeds.iter().map(|s| s.public_key()).collect()).unwrap();
    let committee_hash = committee.committee_hash;
    let line = ScoreLine::start("bft_score", Some(committee)).await;

    let valid = BftVote::sign(
        DEFAULT_CHAIN_ID,
        &committee_hash,
        7,
        0,
        VoteKind::Prevote,
        1,
        None,
        &seeds[1],
    );
    line.publish_from_attacker(
        TOPIC_BFT,
        WireMessage::Bft(Box::new(BftMessage::Vote(Box::new(valid)))),
    )
    .await;
    let mut relayed = 0.0;
    for _ in 0..30 {
        relayed = line.observer_count("bft").await;
        if relayed >= 1.0 {
            break;
        }
    }
    assert_eq!(relayed, 1.0, "a correctly signed vote is relayed");
    assert!(line.victim_count("validation_accept") >= 1.0);

    // Claims to be validator 2 but is signed with a key outside the committee.
    let outsider = MlDsaSecretSeed::from_bytes(&[9; 32]).unwrap();
    for height in 0..3u64 {
        let forged = BftVote::sign(
            DEFAULT_CHAIN_ID,
            &committee_hash,
            20 + height, // within the committee horizon (tip + activation delay)
            0,
            VoteKind::Prevote,
            2,
            None,
            &outsider,
        );
        line.publish_from_attacker(
            TOPIC_BFT,
            WireMessage::Bft(Box::new(BftMessage::Vote(Box::new(forged)))),
        )
        .await;
    }

    line.assert_attacker_graylisted().await;
    assert!(line.victim_count("validation_reject") >= 3.0);
    assert_eq!(
        line.observer_count("bft").await,
        1.0,
        "forged votes are never relayed to the observer"
    );
}

/// Only PeerIds listed in `block_builder_clients` can occupy the Bridge's single candidate
/// build slot; anyone else gets `Candidate(None)` without a build.
#[tokio::test]
async fn build_candidate_is_served_only_to_block_builder_clients() {
    let db_bridge = TempDb::new("bc_bridge");
    let db_client = TempDb::new("bc_client");
    let db_stranger = TempDb::new("bc_stranger");
    let id_client = TempDb::new("bc_client_id");
    let client_peer = load_or_generate_identity(&id_client.path)
        .unwrap()
        .public()
        .to_peer_id();

    let seeds: Vec<MlDsaSecretSeed> = (1u8..=4)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let committee = CommitteeConfig::bft(seeds.iter().map(|s| s.public_key()).collect()).unwrap();
    let mut cfg = NodeConfig::bridge(&db_bridge.path);
    cfg.committee = Some(committee.clone());
    let bridge = spawn_node_actor(cfg).unwrap();
    let mut cfg = NodeConfig::validator(&db_client.path);
    cfg.committee = Some(committee.clone());
    let client_node = spawn_node_actor(cfg).unwrap();
    let mut cfg = NodeConfig::validator(&db_stranger.path);
    cfg.committee = Some(committee);
    let stranger_node = spawn_node_actor(cfg).unwrap();

    let mut p2p_bridge = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            block_builder_clients: vec![client_peer],
            ..P2pConfig::default()
        },
        bridge.clone(),
    )
    .unwrap();
    let bridge_addr =
        tokio::time::timeout(Duration::from_secs(5), p2p_bridge.wait_for_listen_addr())
            .await
            .unwrap()
            .unwrap();
    let mut p2p_client = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            identity_path: Some(id_client.path.clone()),
            bootstrap_peers: vec![bridge_addr.clone()],
            ..P2pConfig::default()
        },
        client_node,
    )
    .unwrap();
    let mut p2p_stranger = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![bridge_addr],
            ..P2pConfig::default()
        },
        stranger_node,
    )
    .unwrap();
    for p2p in [&mut p2p_client, &mut p2p_stranger] {
        assert!(
            tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_peers(1))
                .await
                .unwrap()
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let tip: [u8; 32] = hex::decode(bridge.status().await.unwrap().tip_hash)
        .unwrap()
        .try_into()
        .unwrap();
    let builder = p2p_bridge.peer_id;
    let stranger_offers = p2p_stranger
        .request_block_candidates(
            &[builder],
            tip,
            None,
            [0u8; 32],
            100,
            Duration::from_secs(3),
        )
        .await;
    assert!(
        stranger_offers.is_empty(),
        "a non-client peer must not get a candidate"
    );
    let offered = p2p_client
        .request_block_candidates(
            &[builder],
            tip,
            None,
            [0u8; 32],
            100,
            Duration::from_secs(3),
        )
        .await;
    assert_eq!(
        offered.len(),
        1,
        "the committee client must get a candidate"
    );
    assert_eq!(offered[0].block.header.height, 1);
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
    assert!(
        synced_1,
        "Validator B must receive Block 1 via CompactBlock"
    );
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
    assert!(
        cached_on_b,
        "Validator B should cache Alice's tx for CompactBlock reconstruction"
    );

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

fn isolated_prom_metrics() -> (Registry, SdkMeterProvider, Arc<QtreexoMetrics>) {
    let registry = Registry::new();
    let exporter = opentelemetry_prometheus::exporter()
        .with_registry(registry.clone())
        .build()
        .expect("build prometheus exporter");
    let meter_provider = SdkMeterProvider::builder().with_reader(exporter).build();
    let meter = meter_provider.meter("qtreexo-network-test");
    let metrics = Arc::new(QtreexoMetrics::from_meter(&meter));
    (registry, meter_provider, metrics)
}

fn prom_metric_value(rendered: &str, metric: &str, label_substr: &str) -> Option<f64> {
    rendered
        .lines()
        .filter(|line| {
            !line.starts_with('#')
                && line.starts_with(metric)
                && (label_substr.is_empty() || line.contains(label_substr))
        })
        .filter_map(|line| line.split_whitespace().last()?.parse::<f64>().ok())
        .max_by(|a, b| a.total_cmp(b))
}

#[tokio::test]
async fn quic_v1_compact_block_relay_and_unicast_sync() {
    let db_a = TempDb::new("quic_bridge");
    let db_b = TempDb::new("quic_validator");

    let seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().expect("committee seed").0)
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks).expect("committee");
    let voters: Vec<(u16, MlDsaSecretSeed)> = seeds
        .into_iter()
        .take(3)
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();

    let (_, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (bob_seed, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();
    let (_, carol_pk) = MlDsaSecretSeed::generate().expect("carol");
    let carol_hash = carol_pk.to_pubkey_hash();

    let (reg_a, mp_a, metrics_a) = isolated_prom_metrics();
    let (reg_b, mp_b, metrics_b) = isolated_prom_metrics();

    let mut cfg_a = NodeConfig::bridge(&db_a.path);
    cfg_a.committee = Some(committee.clone());
    cfg_a.metrics = metrics_a.clone();
    let node_a = spawn_node_actor(cfg_a).expect("spawn bridge");

    let mut cfg_b = NodeConfig::validator(&db_b.path);
    cfg_b.committee = Some(committee);
    cfg_b.metrics = metrics_b.clone();
    let node_b = spawn_node_actor(cfg_b).expect("spawn validator");

    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("quic addr a"),
            trace_propagation: true,
            metrics: metrics_a,
            ..P2pConfig::default()
        },
        node_a.clone(),
    )
    .expect("spawn p2p_a");
    let addr_a = tokio::time::timeout(Duration::from_secs(5), p2p_a.wait_for_listen_addr())
        .await
        .expect("timeout addr A")
        .expect("addr A");
    assert_eq!(multiaddr_transport_label(&addr_a), "quic");

    let mut p2p_b = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("quic addr b"),
            bootstrap_peers: vec![addr_a],
            trace_propagation: true,
            metrics: metrics_b,
            ..P2pConfig::default()
        },
        node_b.clone(),
    )
    .expect("spawn p2p_b");
    let addr_b = tokio::time::timeout(Duration::from_secs(5), p2p_b.wait_for_listen_addr())
        .await
        .expect("timeout addr B")
        .expect("addr B");
    assert_eq!(multiaddr_transport_label(&addr_b), "quic");

    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_a.wait_for_peers(1))
            .await
            .expect("timeout peers A")
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_b.wait_for_peers(1))
            .await
            .expect("timeout peers B")
    );
    tokio::time::sleep(Duration::from_millis(800)).await;

    // Blocks 1 & 2 over pure QUIC-v1 CompactBlock Relay
    let _pkg1 = node_a
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("block 1");
    let mut synced_1 = false;
    for _ in 0..40 {
        if node_b.status().await.expect("status b").height == 1 {
            synced_1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced_1, "Validator must sync Block 1 over QUIC-v1");

    let pkg2 = node_a
        .produce_block(Some(bob_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("block 2");
    let cb2_txid = pkg2.block.transactions[0].txid().expect("cb2 txid");
    let cb2_entry = UtxoEntry {
        value: pkg2.block.transactions[0].body.outputs[0].value,
        recipient_pk_hash: bob_hash,
        height: 2,
    };

    let mut synced_2 = false;
    for _ in 0..40 {
        if node_b.status().await.expect("status b").height == 2 {
            synced_2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced_2, "Validator must sync Block 2 over QUIC-v1");

    // Unseen transaction in Block 3 forces unicast `/qtreexo/sync/1.0.0` GetBlockTxs over QUIC-v1
    let mut tx_unseen = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb2_txid,
            vout: 0,
        }],
        vec![TxOut::standard(cb2_entry.value - 500, carol_hash)],
    );
    tx_unseen
        .sign_all_inputs(&[(&bob_seed, &cb2_entry)])
        .expect("sign unseen tx");
    let pkg3 = node_a
        .produce_block(Some(alice_hash), vec![tx_unseen], voters, [0u8; 32], 100)
        .await
        .expect("block 3");

    let mut synced_3 = false;
    for _ in 0..40 {
        if node_b.status().await.expect("status b").height == 3 {
            synced_3 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        synced_3,
        "Validator must recover missing tx via unicast GetBlockTxs over QUIC-v1"
    );
    assert_eq!(
        node_b.status().await.expect("status b").tip_hash,
        hex::encode(pkg3.block.hash())
    );

    let prom_a = render_prometheus_metrics(&reg_a).expect("render prom a");
    let prom_b = render_prometheus_metrics(&reg_b).expect("render prom b");
    assert!(
        prom_metric_value(
            &prom_a,
            "qtreexo_p2p_connections_active",
            r#"transport="quic""#
        )
        .unwrap_or(0.0)
            >= 1.0,
        "Bridge must report active QUIC connection: {prom_a}"
    );
    assert!(
        prom_metric_value(
            &prom_b,
            "qtreexo_p2p_connections_active",
            r#"transport="quic""#
        )
        .unwrap_or(0.0)
            >= 1.0,
        "Validator must report active QUIC connection: {prom_b}"
    );
    assert!(prom_b.contains("qtreexo_p2p_sync_rtt_seconds"));
    assert!(prom_b.contains("qtreexo_p2p_wire_bytes_total"));
    assert!(prom_b.contains(r#"protocol="sync_unicast""#));

    p2p_b.shutdown();
    p2p_a.shutdown();
    node_b.shutdown().await;
    node_a.shutdown().await;
    let _ = mp_b.shutdown();
    let _ = mp_a.shutdown();
}

#[tokio::test]
async fn dual_stack_tcp_and_quic_interop_and_fallback() {
    let db_bridge = TempDb::new("dual_bridge");
    let db_quic = TempDb::new("dual_val_q");
    let db_tcp = TempDb::new("dual_val_t");

    let seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().expect("committee seed").0)
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks).expect("committee");
    let voters: Vec<(u16, MlDsaSecretSeed)> = seeds
        .into_iter()
        .take(3)
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();

    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let (reg_bridge, mp_bridge, metrics_bridge) = isolated_prom_metrics();

    let mut cfg_bridge = NodeConfig::bridge(&db_bridge.path);
    cfg_bridge.committee = Some(committee.clone());
    cfg_bridge.metrics = metrics_bridge.clone();
    let bridge = spawn_node_actor(cfg_bridge).expect("spawn bridge");

    // Reject non-quic-v1 multiaddr when explicitly supplied to `quic_listen_addr`.
    let invalid_res = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("tcp addr"),
            quic_listen_addr: Some("/ip4/127.0.0.1/tcp/0".parse().expect("tcp addr")),
            ..P2pConfig::default()
        },
        bridge.clone(),
    );
    assert!(matches!(invalid_res, Err(NetworkError::Libp2p(_))));

    let mut cfg_q = NodeConfig::validator(&db_quic.path);
    cfg_q.committee = Some(committee.clone());
    let val_q = spawn_node_actor(cfg_q).expect("spawn validator q");

    let mut cfg_t = NodeConfig::validator(&db_tcp.path);
    cfg_t.committee = Some(committee);
    let val_t = spawn_node_actor(cfg_t).expect("spawn validator t");

    // Bridge listens Dual-Stack (TCP + QUIC-v1 simultaneously).
    let mut p2p_bridge = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("tcp addr"),
            quic_listen_addr: Some("/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("quic addr")),
            metrics: metrics_bridge,
            ..P2pConfig::default()
        },
        bridge.clone(),
    )
    .expect("spawn dual-stack bridge");

    let bridge_addrs = tokio::time::timeout(
        Duration::from_secs(5),
        p2p_bridge.wait_for_transports(true, true),
    )
    .await
    .expect("timeout dual-stack listen addrs");
    let tcp_addr = bridge_addrs
        .iter()
        .find(|a| multiaddr_transport_label(a) == "tcp")
        .cloned()
        .expect("bridge must bind TCP listener");
    let quic_addr = bridge_addrs
        .iter()
        .find(|a| multiaddr_transport_label(a) == "quic")
        .cloned()
        .expect("bridge must bind QUIC-v1 listener");

    // Validator Q connects over QUIC-v1; Validator T falls back to TCP only.
    let mut p2p_val_q = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("quic addr"),
            bootstrap_peers: vec![quic_addr],
            ..P2pConfig::default()
        },
        val_q.clone(),
    )
    .expect("spawn p2p_val_q");
    let _ = tokio::time::timeout(Duration::from_secs(5), p2p_val_q.wait_for_listen_addr())
        .await
        .expect("timeout val_q addr");

    let mut p2p_val_t = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("tcp addr"),
            bootstrap_peers: vec![tcp_addr],
            ..P2pConfig::default()
        },
        val_t.clone(),
    )
    .expect("spawn p2p_val_t");
    let _ = tokio::time::timeout(Duration::from_secs(5), p2p_val_t.wait_for_listen_addr())
        .await
        .expect("timeout val_t addr");

    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_bridge.wait_for_peers(2))
            .await
            .expect("timeout bridge peers")
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_val_q.wait_for_peers(1))
            .await
            .expect("timeout val_q peers")
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_val_t.wait_for_peers(1))
            .await
            .expect("timeout val_t peers")
    );
    tokio::time::sleep(Duration::from_millis(800)).await;

    let pkg1 = bridge
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("block 1");
    bridge
        .build_and_submit_payment(alice_seed, bob_hash, 10_000, 500)
        .await
        .expect("submit payment");
    let pkg2 = bridge
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("block 2");
    assert_ne!(pkg1.block.hash(), pkg2.block.hash());

    let mut both_synced = false;
    for _ in 0..50 {
        let h_q = val_q.status().await.expect("status q").height;
        let h_t = val_t.status().await.expect("status t").height;
        if h_q == 2 && h_t == 2 {
            both_synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        both_synced,
        "Dual-stack Bridge must keep both QUIC-only and TCP-only validators synced at height 2"
    );
    let expected_tip = hex::encode(pkg2.block.hash());
    assert_eq!(
        val_q.status().await.expect("status q").tip_hash,
        expected_tip
    );
    assert_eq!(
        val_t.status().await.expect("status t").tip_hash,
        expected_tip
    );

    let prom_bridge = render_prometheus_metrics(&reg_bridge).expect("render dual prom");
    assert!(
        prom_metric_value(
            &prom_bridge,
            "qtreexo_p2p_connections_active",
            r#"transport="quic""#
        )
        .unwrap_or(0.0)
            >= 1.0,
        "Dual-stack Bridge must report >=1 active QUIC connection: {prom_bridge}"
    );
    assert!(
        prom_metric_value(
            &prom_bridge,
            "qtreexo_p2p_connections_active",
            r#"transport="tcp""#
        )
        .unwrap_or(0.0)
            >= 1.0,
        "Dual-stack Bridge must report >=1 active TCP connection: {prom_bridge}"
    );
    assert!(
        prom_metric_value(&prom_bridge, "qtreexo_p2p_peers_connected", "").unwrap_or(0.0) >= 2.0,
        "Dual-stack Bridge must report >=2 unique peers: {prom_bridge}"
    );

    p2p_val_t.shutdown();
    p2p_val_q.shutdown();
    p2p_bridge.shutdown();
    val_t.shutdown().await;
    val_q.shutdown().await;
    bridge.shutdown().await;
    let _ = mp_bridge.shutdown();
}

/// A node whose bootstrap peer is not up yet must keep re-dialing and join once the peer
/// starts listening (startup-order independence / peer restarts without mDNS).
#[tokio::test]
async fn bootstrap_peer_is_redialed_until_it_comes_online() {
    let db_a = TempDb::new("redial_a");
    let db_b = TempDb::new("redial_b");

    // Reserve a free port for A, then release it so A can bind it later.
    let port_a = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr_a: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/{port_a}").parse().unwrap();

    // B starts first: its initial bootstrap dial to A fails (nothing listening).
    let node_b = spawn_node_actor(NodeConfig::validator(&db_b.path)).unwrap();
    let mut p2p_b = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap_peers: vec![addr_a.clone()],
            bootstrap_redial_secs: 1,
            ..P2pConfig::default()
        },
        node_b.clone(),
    )
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), p2p_b.wait_for_listen_addr())
        .await
        .expect("timeout addr B");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // A comes online afterwards on the reserved port, with no bootstrap peers of its own.
    let node_a = spawn_node_actor(NodeConfig::bridge(&db_a.path)).unwrap();
    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: addr_a,
            ..P2pConfig::default()
        },
        node_a.clone(),
    )
    .unwrap();

    assert!(
        tokio::time::timeout(Duration::from_secs(10), p2p_b.wait_for_peers(1))
            .await
            .unwrap_or(false),
        "B must re-dial its bootstrap peer once A is listening"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), p2p_a.wait_for_peers(1))
            .await
            .unwrap_or(false)
    );

    p2p_a.shutdown();
    p2p_b.shutdown();
    node_a.shutdown().await;
    node_b.shutdown().await;
}

/// Writes one multistream-select message (unsigned-varint length, then the line).
async fn mss_send(socket: &mut tokio::net::TcpStream, line: &str) {
    use tokio::io::AsyncWriteExt;
    let msg = format!("{line}\n");
    assert!(msg.len() < 128, "single-byte varint");
    socket.write_all(&[msg.len() as u8]).await.unwrap();
    socket.write_all(msg.as_bytes()).await.unwrap();
}

async fn mss_recv(socket: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let len = socket.read_u8().await.unwrap() as usize;
    let mut buf = vec![0u8; len];
    socket.read_exact(&mut buf).await.unwrap();
    String::from_utf8(buf).unwrap().trim_end().to_string()
}

/// PROTOCOL.md §10: TCP offers only `/tls/1.0.0`. A Noise-only peer (a 0.3.0 node, or an
/// attacker stripping TLS from the negotiation) gets `na`: there is no classical protocol to
/// fall back to.
#[tokio::test]
async fn tcp_offers_only_tls_and_refuses_noise() {
    let db = TempDb::new("tls_only");
    let node = spawn_node_actor(NodeConfig::validator(&db.path)).unwrap();
    let mut p2p = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            ..P2pConfig::default()
        },
        node,
    )
    .unwrap();
    let addr = tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_listen_addr())
        .await
        .unwrap()
        .unwrap();
    let port = addr
        .iter()
        .find_map(|p| match p {
            libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap();

    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    mss_send(&mut socket, "/multistream/1.0.0").await;
    assert_eq!(mss_recv(&mut socket).await, "/multistream/1.0.0");
    mss_send(&mut socket, "/noise").await;
    assert_eq!(mss_recv(&mut socket).await, "na");
    mss_send(&mut socket, "/tls/1.0.0").await;
    assert_eq!(mss_recv(&mut socket).await, "/tls/1.0.0");
}
