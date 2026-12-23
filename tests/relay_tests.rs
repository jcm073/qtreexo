//! Circuit Relay v2 + DCUtR: a node reserves a `/p2p-circuit` address on a relay, a peer
//! reaches it through that address, and the relayed connection is hole-punched into a
//! direct one.

use blockchain::adapters::node_actor::{NodeConfig, NodeHandle, spawn_node_actor};
use blockchain::adapters::observability::{QtreexoMetrics, render_prometheus_metrics};
use blockchain::adapters::p2p_network::{P2pConfig, P2pHandle, spawn_p2p};
use libp2p::{Multiaddr, multiaddr::Protocol};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use prometheus::Registry;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static RELAY_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = RELAY_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "blockchain_relay_{name}_{}_{id}.redb",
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

fn isolated_prom_metrics() -> (Registry, SdkMeterProvider, Arc<QtreexoMetrics>) {
    let registry = Registry::new();
    let exporter = opentelemetry_prometheus::exporter()
        .with_registry(registry.clone())
        .build()
        .expect("build prometheus exporter");
    let meter_provider = SdkMeterProvider::builder().with_reader(exporter).build();
    let meter = meter_provider.meter("qtreexo-relay-test");
    let metrics = Arc::new(QtreexoMetrics::from_meter(&meter));
    (registry, meter_provider, metrics)
}

/// Sum of `qtreexo_p2p_messages_total` for `protocol` / `kind` (any direction).
fn p2p_count(registry: &Registry, protocol: &str, kind: &str) -> f64 {
    let prom = render_prometheus_metrics(registry).unwrap();
    let (protocol, kind) = (
        format!("protocol=\"{protocol}\""),
        format!("kind=\"{kind}\""),
    );
    prom.lines()
        .filter(|l| {
            l.starts_with("qtreexo_p2p_messages_total")
                && l.contains(&protocol)
                && l.contains(&kind)
        })
        .filter_map(|l| l.split_whitespace().last()?.parse::<f64>().ok())
        .sum()
}

fn base_config(metrics: Arc<QtreexoMetrics>) -> P2pConfig {
    P2pConfig {
        listen_addr: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap_redial_secs: 1,
        metrics,
        ..P2pConfig::default()
    }
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

async fn eventually(secs: u64, mut check: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < deadline {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    check()
}

#[tokio::test]
async fn node_reachable_through_relay_circuit_is_hole_punched_to_direct() {
    let dbs: Vec<TempDb> = (0..3).map(|i| TempDb::new(&format!("n{i}"))).collect();
    let nodes: Vec<_> = dbs
        .iter()
        .map(|db| spawn_node_actor(NodeConfig::validator(&db.path)).unwrap())
        .collect();
    let (reg_relay, _mp_relay, m_relay) = isolated_prom_metrics();
    let (reg_a, _mp_a, m_a) = isolated_prom_metrics();
    let (reg_b, _mp_b, m_b) = isolated_prom_metrics();

    // A relay only advertises the hop protocol once it has a confirmed external address
    // (`--p2p-external-addr` or AutoNAT in production).
    let port = free_tcp_port();
    let relay_listen: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
    let (_relay, relay_addr) = spawn(
        P2pConfig {
            listen_addr: relay_listen.clone(),
            external_addrs: vec![relay_listen],
            relay_server: true,
            ..base_config(m_relay)
        },
        nodes[0].clone(),
    )
    .await;

    // A ("behind NAT") only knows the relay and reserves a circuit address on it.
    let (a, _) = spawn(
        P2pConfig {
            relay_addrs: vec![relay_addr.clone()],
            ..base_config(m_a)
        },
        nodes[1].clone(),
    )
    .await;
    assert!(
        eventually(10, || p2p_count(&reg_a, "relay", "reservation_accepted")
            >= 1.0)
        .await,
        "A must get a reservation on the relay"
    );
    assert!(p2p_count(&reg_relay, "relay", "reservation_accepted") >= 1.0);

    // B knows only A's circuit address.
    let circuit = relay_addr
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(a.peer_id));
    let (b, _) = spawn(
        P2pConfig {
            bootstrap_peers: vec![circuit],
            ..base_config(m_b)
        },
        nodes[2].clone(),
    )
    .await;

    assert!(
        eventually(10, || p2p_count(&reg_relay, "relay", "circuit_accepted")
            >= 1.0)
        .await,
        "the relay must carry the B -> A circuit"
    );
    assert!(
        eventually(15, || p2p_count(&reg_a, "dcutr", "success")
            + p2p_count(&reg_b, "dcutr", "success")
            >= 1.0)
        .await,
        "DCUtR must upgrade the relayed connection (a: {} failures, b: {} failures)",
        p2p_count(&reg_a, "dcutr", "failure"),
        p2p_count(&reg_b, "dcutr", "failure"),
    );
    // A is connected to the relay and to B; B to the relay and to A.
    assert!(
        eventually(5, || a.connected_peer_count() == 2
            && b.connected_peer_count() == 2)
        .await
    );
    // The end-to-end session inside the circuit and the direct links are all hybrid TLS
    // (PROTOCOL.md §10): nothing was refused and nothing negotiated a classical group.
    for reg in [&reg_relay, &reg_a, &reg_b] {
        assert_eq!(handshakes(reg, None, "rejected"), 0.0);
        assert_eq!(handshakes(reg, None, "failed"), 0.0);
    }
    assert!(
        handshakes(&reg_a, Some("relay"), "ok") + handshakes(&reg_b, Some("relay"), "ok") >= 2.0
    );
    assert!(handshakes(&reg_relay, Some("tcp"), "ok") >= 2.0);
}

/// `qtreexo_p2p_secure_handshakes_total` by `result` (and `transport`, if given); every
/// counted successful handshake must have negotiated X25519MLKEM768.
fn handshakes(registry: &Registry, transport: Option<&str>, result: &str) -> f64 {
    let prom = render_prometheus_metrics(registry).unwrap();
    let transport = transport.map(|t| format!("transport=\"{t}\""));
    let result = format!("result=\"{result}\"");
    prom.lines()
        .filter(|l| l.starts_with("qtreexo_p2p_secure_handshakes_total"))
        .inspect(|l| {
            if l.contains("result=\"ok\"") {
                assert!(l.contains("group=\"X25519MLKEM768\""), "{l}");
            }
        })
        .filter(|l| transport.as_ref().is_none_or(|t| l.contains(t)) && l.contains(&result))
        .filter_map(|l| l.split_whitespace().last()?.parse::<f64>().ok())
        .sum()
}

#[tokio::test]
async fn relay_reservation_is_denied_by_nodes_without_relay_server() {
    let dbs: Vec<TempDb> = (0..2).map(|i| TempDb::new(&format!("d{i}"))).collect();
    let nodes: Vec<_> = dbs
        .iter()
        .map(|db| spawn_node_actor(NodeConfig::validator(&db.path)).unwrap())
        .collect();
    let (_reg, _mp, m) = isolated_prom_metrics();
    let (reg_a, _mp_a, m_a) = isolated_prom_metrics();

    // Plain node: no relay server (even though it is externally reachable).
    let port = free_tcp_port();
    let plain_listen: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
    let (_plain, plain_addr) = spawn(
        P2pConfig {
            listen_addr: plain_listen.clone(),
            external_addrs: vec![plain_listen],
            ..base_config(m)
        },
        nodes[0].clone(),
    )
    .await;
    let (_a, _) = spawn(
        P2pConfig {
            relay_addrs: vec![plain_addr],
            ..base_config(m_a)
        },
        nodes[1].clone(),
    )
    .await;

    // The listener fails (no hop protocol) and is retried every tick, never reserved.
    assert!(
        eventually(5, || p2p_count(&reg_a, "relay", "listener_closed") >= 2.0).await,
        "circuit listener must close and be retried"
    );
    assert_eq!(p2p_count(&reg_a, "relay", "reservation_accepted"), 0.0);
}
