//! Phases 3-4 of P2P_DISCOVERY.md: Kademlia peer discovery, AutoNAT and DNS bootstraps.

use blockchain::adapters::node_actor::{NodeConfig, NodeHandle, spawn_node_actor};
use blockchain::adapters::p2p_network::{
    KadMode, P2pConfig, P2pHandle, is_acceptable_peer_addr, kad_protocol, spawn_p2p,
};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{CommitteeConfig, DEFAULT_CHAIN_ID};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static KAD_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = KAD_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "blockchain_kad_{name}_{}_{id}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn committee() -> (CommitteeConfig, Vec<MlDsaSecretSeed>) {
    let seeds: Vec<MlDsaSecretSeed> = (1u8..=5)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    (CommitteeConfig::bft(pks[0..4].to_vec()).unwrap(), seeds)
}

/// LAN/test Kademlia config: loopback addresses accepted, fast discovery ticks.
fn kad_config(mode: KadMode, chain_id: u32, bootstrap: Vec<Multiaddr>) -> P2pConfig {
    P2pConfig {
        listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap_peers: bootstrap,
        chain_id,
        kad_mode: mode,
        allow_private_addrs: true,
        discovery_interval: Duration::from_millis(500),
        ..P2pConfig::default()
    }
}

async fn spawn(cfg: P2pConfig, node: NodeHandle) -> (P2pHandle, Multiaddr) {
    let mut p2p = spawn_p2p(cfg, node).unwrap();
    let addr = tokio::time::timeout(Duration::from_secs(5), p2p.wait_for_listen_addr())
        .await
        .unwrap()
        .unwrap();
    let full = addr.with(Protocol::P2p(p2p.peer_id));
    (p2p, full)
}

async fn eventually(secs: u64, mut check: impl AsyncFnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < deadline {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    check().await
}

#[test]
fn kad_protocol_mode_parsing_and_wan_address_filter() {
    assert_eq!(
        kad_protocol(DEFAULT_CHAIN_ID).as_ref(),
        "/qtreexo/42545051/kad/1.0.0"
    );
    assert_ne!(kad_protocol(1), kad_protocol(2));
    assert_eq!("server".parse::<KadMode>(), Ok(KadMode::Server));
    assert_eq!("AUTO".parse::<KadMode>(), Ok(KadMode::Auto));
    assert_eq!("off".parse::<KadMode>(), Ok(KadMode::Off));
    assert!("dht".parse::<KadMode>().is_err());
    assert_eq!(P2pConfig::default().kad_mode, KadMode::Off);

    let addr = |s: &str| s.parse::<Multiaddr>().unwrap();
    for public in [
        "/ip4/8.8.8.8/tcp/9001",
        "/ip6/2001:4860::8888/tcp/9001",
        "/dns4/seed.example.org/tcp/9001",
    ] {
        assert!(is_acceptable_peer_addr(&addr(public), false), "{public}");
    }
    for private in [
        "/ip4/10.0.0.1/tcp/9001",
        "/ip4/172.28.0.10/tcp/9001",
        "/ip4/192.168.1.5/tcp/9001",
        "/ip4/127.0.0.1/tcp/9001",
        "/ip4/169.254.1.1/tcp/9001",
        "/ip4/100.64.0.1/tcp/9001",
        "/ip6/::1/tcp/9001",
        "/ip6/fd00::1/tcp/9001",
        "/ip6/fe80::1/tcp/9001",
    ] {
        assert!(!is_acceptable_peer_addr(&addr(private), false), "{private}");
        assert!(
            is_acceptable_peer_addr(&addr(private), true),
            "{private} in LAN mode"
        );
    }
    assert!(!is_acceptable_peer_addr(
        &addr("/ip4/0.0.0.0/tcp/9001"),
        true
    ));
}

/// 15 nodes in a chain, each knowing only its predecessor: Kademlia must spread them into
/// a mesh where every node has at least 4 peers and a block from one end reaches the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifteen_node_chain_converges_through_kademlia() {
    const N: usize = 15;
    let (committee, seeds) = committee();
    let dbs: Vec<TempDb> = (0..N).map(|i| TempDb::new(&format!("chain_{i}"))).collect();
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

    let mut p2ps: Vec<P2pHandle> = Vec::new();
    let mut prev: Option<Multiaddr> = None;
    for node in &nodes {
        let bootstrap = prev.iter().cloned().collect();
        let (p2p, addr) = spawn(
            kad_config(KadMode::Server, DEFAULT_CHAIN_ID, bootstrap),
            node.clone(),
        )
        .await;
        p2ps.push(p2p);
        prev = Some(addr);
    }

    let converged = eventually(40, async || {
        p2ps.iter().all(|p| p.connected_peer_count() >= 4)
    })
    .await;
    let counts: Vec<usize> = p2ps.iter().map(|p| p.connected_peer_count()).collect();
    assert!(converged, "every node needs >= 4 peers, got {counts:?}");
    // Inbound peers only enter the table once their identify (listen addrs) arrives.
    let far = p2ps[N - 1].clone();
    let table_grew = eventually(15, async || far.kad_routing_table().await.len() >= 4).await;
    assert!(
        table_grew,
        "the last node's routing table must grow past its single bootstrap: {}",
        far.kad_routing_table().await.len()
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let voters = vec![
        (0u16, seeds[0].clone()),
        (1u16, seeds[1].clone()),
        (2u16, seeds[2].clone()),
    ];
    let pkg = nodes[0]
        .produce_block(
            Some(seeds[4].public_key().to_pubkey_hash()),
            vec![],
            voters,
            [0u8; 32],
            100,
        )
        .await
        .unwrap();
    let last = nodes[N - 1].clone();
    let want = hex::encode(pkg.block.hash());
    let reached = eventually(15, async || {
        last.status()
            .await
            .map(|s| s.tip_hash == want)
            .unwrap_or(false)
    })
    .await;
    assert!(reached, "block 1 from node 0 must reach node {}", N - 1);
}

/// A node in `KadMode::Client` (or with kad off) uses the DHT without being stored in anyone's
/// routing table, which is how validators stay out of the public DHT.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_and_disabled_nodes_stay_out_of_routing_tables() {
    let (committee, _) = committee();
    let dbs: Vec<TempDb> = (0..5).map(|i| TempDb::new(&format!("roles_{i}"))).collect();
    let nodes: Vec<NodeHandle> = dbs
        .iter()
        .map(|db| {
            let mut cfg = NodeConfig::validator(&db.path);
            cfg.committee = Some(committee.clone());
            spawn_node_actor(cfg).unwrap()
        })
        .collect();

    let (s0, a0) = spawn(
        kad_config(KadMode::Server, DEFAULT_CHAIN_ID, vec![]),
        nodes[0].clone(),
    )
    .await;
    let (s1, a1) = spawn(
        kad_config(KadMode::Server, DEFAULT_CHAIN_ID, vec![a0.clone()]),
        nodes[1].clone(),
    )
    .await;
    let (s2, _) = spawn(
        kad_config(KadMode::Server, DEFAULT_CHAIN_ID, vec![a1]),
        nodes[2].clone(),
    )
    .await;
    let (client, _) = spawn(
        kad_config(KadMode::Client, DEFAULT_CHAIN_ID, vec![a0.clone()]),
        nodes[3].clone(),
    )
    .await;
    let (off, _) = spawn(
        kad_config(KadMode::Off, DEFAULT_CHAIN_ID, vec![a0]),
        nodes[4].clone(),
    )
    .await;

    let servers = [&s0, &s1, &s2];
    let client_learned = eventually(20, async || client.kad_routing_table().await.len() >= 3).await;
    assert!(client_learned, "the client must discover all 3 servers");

    tokio::time::sleep(Duration::from_secs(2)).await;
    for (i, s) in servers.iter().enumerate() {
        let table = s.kad_routing_table().await;
        assert!(
            !table.contains(&client.peer_id),
            "server {i} must not store the client"
        );
        assert!(
            !table.contains(&off.peer_id),
            "server {i} must not store the kad-off node"
        );
    }
    assert!(off.kad_routing_table().await.is_empty());
    assert!(
        s2.kad_routing_table().await.contains(&s0.peer_id),
        "servers find each other through the DHT"
    );
}

/// A server of another network that bootstraps through this network's node is disconnected
/// after identify and never enters this network's routing tables.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreign_network_server_never_enters_routing_tables() {
    let (committee, _) = committee();
    let dbs: Vec<TempDb> = (0..3)
        .map(|i| TempDb::new(&format!("foreign_{i}")))
        .collect();
    let nodes: Vec<NodeHandle> = dbs
        .iter()
        .map(|db| {
            let mut cfg = NodeConfig::validator(&db.path);
            cfg.committee = Some(committee.clone());
            spawn_node_actor(cfg).unwrap()
        })
        .collect();

    let (x0, ax0) = spawn(
        kad_config(KadMode::Server, DEFAULT_CHAIN_ID, vec![]),
        nodes[0].clone(),
    )
    .await;
    let (x1, _) = spawn(
        kad_config(KadMode::Server, DEFAULT_CHAIN_ID, vec![ax0.clone()]),
        nodes[1].clone(),
    )
    .await;
    let mut foreign_cfg = kad_config(KadMode::Server, 0x5154_5354, vec![ax0]);
    foreign_cfg.bootstrap_redial_secs = 0;
    let (y, _) = spawn(foreign_cfg, nodes[2].clone()).await;

    let x_linked = eventually(10, async || {
        x1.kad_routing_table().await.contains(&x0.peer_id)
    })
    .await;
    assert!(x_linked, "same-network servers must still find each other");

    let y_dropped = eventually(10, async || y.connected_peer_count() == 0).await;
    assert!(y_dropped, "the foreign server must be disconnected");
    tokio::time::sleep(Duration::from_secs(2)).await;
    for x in [&x0, &x1] {
        let table: Vec<PeerId> = x.kad_routing_table().await;
        assert!(
            !table.contains(&y.peer_id),
            "foreign server leaked into a routing table"
        );
    }
}

/// Phase 4: with `KadMode::Auto` a node starts as a DHT client and only becomes a server once an
/// AutoNAT dial-back from a peer confirms it is reachable; then other servers store it.
/// Without any AutoNAT server around it stays a client and is never advertised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn autonat_moves_auto_mode_to_server_only_when_reachability_is_confirmed() {
    let (committee, _) = committee();
    let dbs: Vec<TempDb> = (0..4)
        .map(|i| TempDb::new(&format!("autonat_{i}")))
        .collect();
    let nodes: Vec<NodeHandle> = dbs
        .iter()
        .map(|db| {
            let mut cfg = NodeConfig::validator(&db.path);
            cfg.committee = Some(committee.clone());
            spawn_node_actor(cfg).unwrap()
        })
        .collect();
    let fast_probe = |mut cfg: P2pConfig| {
        cfg.autonat_probe_delay = Duration::from_millis(500);
        cfg
    };

    // Reachable path: a DHT server (which also answers AutoNAT probes).
    let (server, server_addr) = spawn(
        fast_probe(kad_config(KadMode::Server, DEFAULT_CHAIN_ID, vec![])),
        nodes[0].clone(),
    )
    .await;
    let (auto, _) = spawn(
        fast_probe(kad_config(
            KadMode::Auto,
            DEFAULT_CHAIN_ID,
            vec![server_addr],
        )),
        nodes[1].clone(),
    )
    .await;
    assert_eq!(
        auto.kad_server_mode().await,
        Some(false),
        "auto starts as client"
    );
    let promoted = eventually(20, async || auto.kad_server_mode().await == Some(true)).await;
    assert!(
        promoted,
        "a confirmed dial-back must switch kad auto to server"
    );
    let stored = eventually(10, async || {
        server.kad_routing_table().await.contains(&auto.peer_id)
    })
    .await;
    assert!(
        stored,
        "once server, the node is advertised and enters the routing table"
    );

    // No AutoNAT server reachable (its only peer runs without kad/autonat): stays client.
    let (off, off_addr) = spawn(
        kad_config(KadMode::Off, DEFAULT_CHAIN_ID, vec![]),
        nodes[2].clone(),
    )
    .await;
    let (isolated, _) = spawn(
        fast_probe(kad_config(KadMode::Auto, DEFAULT_CHAIN_ID, vec![off_addr])),
        nodes[3].clone(),
    )
    .await;
    assert!(
        eventually(5, async || isolated.connected_peer_count() >= 1).await,
        "the isolated node must still connect to its bootstrap"
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        isolated.kad_server_mode().await,
        Some(false),
        "without a confirmed external address kad auto must stay client"
    );
    assert_eq!(off.kad_server_mode().await, None, "kad off reports no mode");
}

/// Phase 4: bootstraps may be DNS names (`/dns4`, and `/dnsaddr` seeds in production).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_bootstrap_address_is_resolved_and_dialed() {
    let (committee, _) = committee();
    let dbs: Vec<TempDb> = (0..2).map(|i| TempDb::new(&format!("dns_{i}"))).collect();
    let nodes: Vec<NodeHandle> = dbs
        .iter()
        .map(|db| {
            let mut cfg = NodeConfig::validator(&db.path);
            cfg.committee = Some(committee.clone());
            spawn_node_actor(cfg).unwrap()
        })
        .collect();

    let (target, target_addr) = spawn(
        kad_config(KadMode::Off, DEFAULT_CHAIN_ID, vec![]),
        nodes[0].clone(),
    )
    .await;
    let port = target_addr
        .iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap();
    let dns_addr: Multiaddr = format!("/dns4/localhost/tcp/{port}/p2p/{}", target.peer_id)
        .parse()
        .unwrap();
    let mut cfg = kad_config(KadMode::Off, DEFAULT_CHAIN_ID, vec![dns_addr]);
    cfg.bootstrap_redial_secs = 1;
    let (dialer, _) = spawn(cfg, nodes[1].clone()).await;
    assert!(
        eventually(10, async || dialer.connected_peer_count() == 1).await,
        "the /dns4/localhost bootstrap must resolve and connect"
    );
    // The bootstrap is pinned by PeerId, so later redial ticks recognise it as linked even
    // though the connection reports the resolved IP instead of the DNS name.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(dialer.connected_peer_count(), 1);
    assert_eq!(target.connected_peer_count(), 1);
}
