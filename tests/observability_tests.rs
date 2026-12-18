use blockchain::adapters::api_guard::{ApiGuard, ApiGuardConfig};
use blockchain::adapters::grpc_api::proto::qtreexo_node_client::QtreexoNodeClient;
use blockchain::adapters::grpc_api::proto::{GetStatusRequest, SubmitTransactionRequest};
use blockchain::adapters::grpc_api::{GrpcState, spawn_grpc_server};
use blockchain::adapters::node_actor::{NodeConfig, spawn_node_actor};
use blockchain::adapters::observability::{
    QtreexoMetrics, WireTraceContext, render_prometheus_metrics, spawn_metrics_server,
};
use blockchain::adapters::p2p_network::{
    P2pConfig, TOPIC_TX, WireMessage, decode_wire_message, encode_wire_message, spawn_p2p,
};
use blockchain::adapters::rest_api::{RpcState, spawn_rpc_server};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{
    CommitteeConfig, DEFAULT_CHAIN_ID, OutPoint, Transaction, TxOut, UtxoEntry,
};
use opentelemetry::global;
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use prometheus::Registry;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tonic::metadata::MetadataValue;
use tonic::transport::Endpoint;
use tonic::{Code, Request};
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_reflection::pb::v1::ServerReflectionRequest;
use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient;
use tonic_reflection::pb::v1::server_reflection_request::MessageRequest;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

static OBS_DB_COUNTER: AtomicU64 = AtomicU64::new(0);
static TEST_TRACER: OnceLock<(InMemorySpanExporter, SdkTracerProvider)> = OnceLock::new();

fn test_tracer() -> &'static (InMemorySpanExporter, SdkTracerProvider) {
    TEST_TRACER.get_or_init(|| {
        global::set_text_map_propagator(TraceContextPropagator::new());
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        global::set_tracer_provider(provider.clone());
        let tracer = provider.tracer("qtreexo-observability-tests");
        let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
        let _ = tracing_subscriber::registry()
            .with(EnvFilter::new("info"))
            .with(otel_layer)
            .try_init();
        (exporter, provider)
    })
}

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = OBS_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_obs_{name}_{pid}_{id}.redb"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn build_bft_committee() -> (CommitteeConfig, Vec<(u16, MlDsaSecretSeed)>) {
    let seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().expect("validator seed").0)
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks).expect("bft committee");
    let voters = seeds
        .into_iter()
        .take(3)
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();
    (committee, voters)
}

async fn http_request_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect rpc");
    let mut header_lines = String::new();
    for (k, v) in extra_headers {
        header_lines.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = match body {
        Some(json) => format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{header_lines}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        ),
        None => format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{header_lines}Connection: close\r\n\r\n"
        ),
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
    (status_code, head.to_string(), body_part.to_string())
}

fn isolated_prometheus_metrics() -> (Registry, SdkMeterProvider, Arc<QtreexoMetrics>) {
    let registry = Registry::new();
    let prom_exporter = opentelemetry_prometheus::exporter()
        .with_registry(registry.clone())
        .build()
        .expect("build prometheus exporter");
    let meter_provider = SdkMeterProvider::builder()
        .with_reader(prom_exporter)
        .build();
    let meter = meter_provider.meter("qtreexo-test");
    let metrics = Arc::new(QtreexoMetrics::from_meter(&meter));
    (registry, meter_provider, metrics)
}

#[tokio::test]
async fn otel_w3c_traceparent_propagation_rest_and_grpc_to_node_actor() {
    let (exporter, tracer_provider) = test_tracer();
    let db = TempDb::new("trace_prop");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let (_reg, meter_provider, metrics) = isolated_prometheus_metrics();
    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    cfg.metrics = metrics.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    // Block 1: Mint coinbase to Alice for later gRPC tx submission.
    let pkg1 = handle
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("mine block 1");
    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_entry = UtxoEntry {
        value: pkg1.block.transactions[0].body.outputs[0].value,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        RpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: None,
            metrics: metrics.clone(),
            prometheus_registry: None,
        },
    )
    .await
    .expect("spawn rpc");

    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        GrpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: None,
            metrics,
        },
    )
    .await
    .expect("spawn grpc");

    // 1. REST W3C traceparent propagation
    let rest_trace_id = "11111111111111111111111111111111";
    let rest_tp = format!("00-{rest_trace_id}-1111111111111111-01");
    let (status, _, _) =
        http_request_with_headers(rpc.local_addr, "GET", "/health", &[("traceparent", &rest_tp)], None)
            .await;
    assert_eq!(status, 200);

    // 2. gRPC W3C traceparent propagation (GetStatus)
    let mut client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");
    let grpc_trace_id = "22222222222222222222222222222222";
    let grpc_tp = format!("00-{grpc_trace_id}-2222222222222222-01");
    let mut req = Request::new(GetStatusRequest {});
    req.metadata_mut().insert(
        "traceparent",
        MetadataValue::try_from(grpc_tp.as_str()).expect("valid traceparent"),
    );
    client.get_status(req).await.expect("grpc get_status");

    // 3. Cross-thread span propagation: gRPC SubmitTransaction -> Tokio -> NodeActor OS thread
    let mut tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![TxOut::standard(cb1_entry.value - 500, bob_hash)],
    );
    tx.sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign tx");
    let tx_trace_id = "33333333333333333333333333333333";
    let tx_tp = format!("00-{tx_trace_id}-3333333333333333-01");
    let mut submit_req = Request::new(SubmitTransactionRequest {
        tx_bytes: tx.serialize().expect("serialize"),
    });
    submit_req.metadata_mut().insert(
        "traceparent",
        MetadataValue::try_from(tx_tp.as_str()).expect("valid traceparent"),
    );
    client
        .submit_transaction(submit_req)
        .await
        .expect("submit_transaction");

    tracer_provider.force_flush().expect("flush traces");
    let spans = exporter.get_finished_spans().expect("finished spans");

    let has_span = |tid: &str, name: &str| {
        spans
            .iter()
            .any(|s| s.span_context.trace_id().to_string() == tid && s.name == name)
    };
    assert!(
        has_span(rest_trace_id, "rest.request"),
        "expected rest.request span carrying W3C traceparent"
    );
    assert!(
        has_span(grpc_trace_id, "grpc.request"),
        "expected grpc.request span carrying W3C traceparent"
    );
    assert!(
        has_span(tx_trace_id, "grpc.request"),
        "expected grpc.request span for SubmitTransaction"
    );
    assert!(
        has_span(tx_trace_id, "node.submit_transaction"),
        "expected node.submit_transaction span on dedicated NodeActor thread to share gRPC trace_id"
    );

    grpc.shutdown();
    rpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}

#[tokio::test]
async fn prometheus_metrics_dedicated_and_rpc_reflect_live_state() {
    let db = TempDb::new("prom_live");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let (registry, meter_provider, metrics) = isolated_prometheus_metrics();
    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    cfg.metrics = metrics.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    let metrics_srv =
        spawn_metrics_server("127.0.0.1:0".parse().expect("addr"), registry.clone())
            .await
            .expect("spawn metrics server");

    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        RpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: None,
            metrics: metrics.clone(),
            prometheus_registry: Some(registry.clone()),
        },
    )
    .await
    .expect("spawn rpc");

    let pkg1 = handle
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 1");
    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_entry = UtxoEntry {
        value: pkg1.block.transactions[0].body.outputs[0].value,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    let mut tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![TxOut::standard(cb1_entry.value - 500, bob_hash)],
    );
    tx.sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign tx");
    let tx_json = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(tx.serialize().expect("ser")));
    let (post_code, _, _) =
        http_request_with_headers(rpc.local_addr, "POST", "/tx", &[], Some(&tx_json)).await;
    assert_eq!(post_code, 200);

    let (m_code, m_head, m_body) =
        http_request_with_headers(metrics_srv.local_addr, "GET", "/metrics", &[], None).await;
    assert_eq!(m_code, 200);
    assert!(m_head.to_ascii_lowercase().contains("text/plain"));

    for expected in [
        "qtreexo_chain_height",
        "qtreexo_utxo_count",
        "qtreexo_mempool_txs",
        "qtreexo_block_commit_duration_seconds",
        "qtreexo_tx_submitted_total",
        "qtreexo_api_requests_total",
        "qtreexo_api_request_duration_seconds",
    ] {
        assert!(
            m_body.contains(expected),
            "expected Prometheus output to contain {expected}\nActual:\n{m_body}"
        );
    }
    assert!(m_body.contains(r#"qtreexo_chain_height{mode="bridge""#));
    assert!(m_body.contains(r#"qtreexo_mempool_txs{mode="bridge""#));

    metrics_srv.shutdown();
    rpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}

#[tokio::test]
async fn api_guard_bearer_auth_on_rest_and_grpc() {
    let db = TempDb::new("bearer_auth");
    let (committee, _) = build_bft_committee();
    let (registry, meter_provider, metrics) = isolated_prometheus_metrics();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    cfg.metrics = metrics.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    let secret = "qtreexo-super-secret-2026";
    let guard = ApiGuard::from_config(&ApiGuardConfig {
        bearer_token: Some(secret.to_string()),
        rate_limit_rps: 0,
        rate_limit_burst: 0,
    })
    .expect("guard active");

    let metrics_srv =
        spawn_metrics_server("127.0.0.1:0".parse().expect("addr"), registry.clone())
            .await
            .expect("spawn metrics server");

    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        RpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: Some(guard.clone()),
            metrics: metrics.clone(),
            prometheus_registry: Some(registry.clone()),
        },
    )
    .await
    .expect("spawn rpc");

    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        GrpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: Some(guard),
            metrics,
        },
    )
    .await
    .expect("spawn grpc");

    // 1. REST probe & dedicated metrics exemption vs RPC protection
    let (health_code, _, _) =
        http_request_with_headers(rpc.local_addr, "GET", "/health", &[], None).await;
    assert_eq!(health_code, 200);

    let (ded_metrics_code, _, _) =
        http_request_with_headers(metrics_srv.local_addr, "GET", "/metrics", &[], None).await;
    assert_eq!(ded_metrics_code, 200);

    let (rpc_metrics_unauth, _, _) =
        http_request_with_headers(rpc.local_addr, "GET", "/metrics", &[], None).await;
    assert_eq!(rpc_metrics_unauth, 401);

    let auth_val = format!("Bearer {secret}");
    let (rpc_metrics_auth, _, _) = http_request_with_headers(
        rpc.local_addr,
        "GET",
        "/metrics",
        &[("Authorization", &auth_val)],
        None,
    )
    .await;
    assert_eq!(rpc_metrics_auth, 200);

    let (mempool_unauth, _, _) =
        http_request_with_headers(rpc.local_addr, "GET", "/mempool", &[], None).await;
    assert_eq!(mempool_unauth, 401);

    let (mempool_wrong, _, _) = http_request_with_headers(
        rpc.local_addr,
        "GET",
        "/mempool",
        &[("Authorization", "Bearer wrong-token")],
        None,
    )
    .await;
    assert_eq!(mempool_wrong, 401);

    let lower_scheme = format!("bearer {secret}");
    let (mempool_ok, _, _) = http_request_with_headers(
        rpc.local_addr,
        "GET",
        "/mempool",
        &[("Authorization", &lower_scheme)],
        None,
    )
    .await;
    assert_eq!(mempool_ok, 200);

    // 2. gRPC Health probe stays open while QtreexoNode & Reflection enforce Bearer auth
    let channel = Endpoint::from_shared(format!("http://{}", grpc.local_addr))
        .expect("endpoint")
        .connect()
        .await
        .expect("connect");

    let mut health = HealthClient::new(channel.clone());
    let h = health
        .check(HealthCheckRequest {
            service: "qtreexo.v1.QtreexoNode".to_string(),
        })
        .await
        .expect("health open without token")
        .into_inner();
    assert_eq!(h.status, ServingStatus::Serving as i32);

    let mut unauth_node = QtreexoNodeClient::new(channel.clone());
    let err_missing = unauth_node
        .get_status(GetStatusRequest {})
        .await
        .expect_err("missing token rejected");
    assert_eq!(err_missing.code(), Code::Unauthenticated);

    let mut wrong_req = Request::new(GetStatusRequest {});
    wrong_req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from("Bearer invalid-token").expect("meta"),
    );
    let err_wrong = unauth_node
        .get_status(wrong_req)
        .await
        .expect_err("wrong token rejected");
    assert_eq!(err_wrong.code(), Code::Unauthenticated);

    let mut unauth_refl = ServerReflectionClient::new(channel.clone());
    let refl_err = unauth_refl
        .server_reflection_info(tokio_stream::iter(vec![ServerReflectionRequest {
            host: String::new(),
            message_request: Some(MessageRequest::ListServices(String::new())),
        }]))
        .await
        .expect_err("reflection also protected by token");
    assert_eq!(refl_err.code(), Code::Unauthenticated);

    let bearer_meta: MetadataValue<_> = format!("Bearer {secret}").parse().expect("bearer meta");
    let mut authed_node = QtreexoNodeClient::with_interceptor(channel, move |mut req: Request<()>| {
        req.metadata_mut()
            .insert("authorization", bearer_meta.clone());
        Ok(req)
    });
    let ok_status = authed_node
        .get_status(GetStatusRequest {})
        .await
        .expect("authorized get_status")
        .into_inner();
    assert_eq!(ok_status.mode, "bridge");

    let rendered = render_prometheus_metrics(&registry).expect("render prom");
    assert!(rendered.contains(r#"protocol="rest",reason="unauthorized""#));
    assert!(rendered.contains(r#"protocol="grpc",reason="unauthorized""#));

    metrics_srv.shutdown();
    grpc.shutdown();
    rpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}

#[tokio::test]
async fn api_guard_rate_limiter_enforces_burst_on_rest_and_grpc() {
    let db = TempDb::new("rate_limit");
    let (committee, _) = build_bft_committee();
    let (registry, meter_provider, metrics) = isolated_prometheus_metrics();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    cfg.metrics = metrics.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    let rest_guard = ApiGuard::from_config(&ApiGuardConfig {
        bearer_token: None,
        rate_limit_rps: 1,
        rate_limit_burst: 2,
    })
    .expect("rest guard");

    let grpc_guard = ApiGuard::from_config(&ApiGuardConfig {
        bearer_token: None,
        rate_limit_rps: 1,
        rate_limit_burst: 2,
    })
    .expect("grpc guard");

    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        RpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: Some(rest_guard),
            metrics: metrics.clone(),
            prometheus_registry: Some(registry.clone()),
        },
    )
    .await
    .expect("spawn rpc");

    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        GrpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: Some(grpc_guard),
            metrics,
        },
    )
    .await
    .expect("spawn grpc");

    // Burst 5 REST calls: initial burst (2) succeeds, remaining trigger 429 + Retry-After: 1
    let mut rest_ok = 0usize;
    let mut rest_429 = 0usize;
    for _ in 0..5 {
        let (code, head, _) =
            http_request_with_headers(rpc.local_addr, "GET", "/mempool", &[], None).await;
        match code {
            200 => rest_ok += 1,
            429 => {
                assert!(head.to_ascii_lowercase().contains("retry-after: 1"));
                rest_429 += 1;
            }
            other => panic!("unexpected REST status during rate limit test: {other}"),
        }
    }
    assert_eq!(rest_ok, 2);
    assert_eq!(rest_429, 3);

    // Burst 5 gRPC calls: initial burst (2) succeeds, remaining trigger Code::ResourceExhausted
    let mut grpc_client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");
    let mut grpc_ok = 0usize;
    let mut grpc_limited = 0usize;
    for _ in 0..5 {
        match grpc_client.get_status(GetStatusRequest {}).await {
            Ok(_) => grpc_ok += 1,
            Err(status) => {
                assert_eq!(status.code(), Code::ResourceExhausted);
                grpc_limited += 1;
            }
        }
    }
    assert_eq!(grpc_ok, 2);
    assert_eq!(grpc_limited, 3);

    let rendered = render_prometheus_metrics(&registry).expect("render prom");
    assert!(rendered.contains(r#"protocol="rest",reason="rate_limited""#));
    assert!(rendered.contains(r#"protocol="grpc",reason="rate_limited""#));

    grpc.shutdown();
    rpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}

#[tokio::test]
async fn p2p_tcp_traceparent_propagation_and_sync_rtt_metrics() {
    let (exporter, tracer_provider) = test_tracer();
    let db_a = TempDb::new("p2p_trace_bridge");
    let db_b = TempDb::new("p2p_trace_validator");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (bob_seed, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let (reg_a, mp_a, metrics_a) = isolated_prometheus_metrics();
    let (reg_b, mp_b, metrics_b) = isolated_prometheus_metrics();

    let mut cfg_a = NodeConfig::bridge(&db_a.path);
    cfg_a.committee = Some(committee.clone());
    cfg_a.metrics = metrics_a.clone();
    let bridge_handle = spawn_node_actor(cfg_a).expect("spawn bridge");

    let mut cfg_b = NodeConfig::validator(&db_b.path);
    cfg_b.committee = Some(committee);
    cfg_b.metrics = metrics_b.clone();
    let validator_handle = spawn_node_actor(cfg_b).expect("spawn validator");

    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("listen addr a"),
            trace_propagation: true,
            metrics: metrics_a.clone(),
            ..P2pConfig::default()
        },
        bridge_handle.clone(),
    )
    .expect("spawn p2p_a");
    let addr_a = timeout(Duration::from_secs(5), p2p_a.wait_for_listen_addr())
        .await
        .expect("timeout addr A")
        .expect("addr A");

    let mut p2p_b = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("listen addr b"),
            bootstrap_peers: vec![addr_a],
            trace_propagation: true,
            metrics: metrics_b.clone(),
            ..P2pConfig::default()
        },
        validator_handle.clone(),
    )
    .expect("spawn p2p_b");
    let _ = timeout(Duration::from_secs(5), p2p_b.wait_for_listen_addr())
        .await
        .expect("timeout addr B");

    assert!(
        timeout(Duration::from_secs(5), p2p_a.wait_for_peers(1))
            .await
            .expect("timeout peers A"),
        "Bridge must see Validator connected"
    );
    assert!(
        timeout(Duration::from_secs(5), p2p_b.wait_for_peers(1))
            .await
            .expect("timeout peers B"),
        "Validator must see Bridge connected"
    );
    tokio::time::sleep(Duration::from_millis(800)).await;

    // Setup blocks 1 and 2 so both Alice and Bob own mature coinbase UTXOs across the mesh.
    let pkg1 = bridge_handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("mine block 1");
    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_entry = UtxoEntry {
        value: pkg1.block.transactions[0].body.outputs[0].value,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    let mut synced_1 = false;
    for _ in 0..40 {
        if validator_handle.status().await.expect("status b").height == 1 {
            synced_1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced_1, "Validator must sync Block 1 over CompactBlock");

    let pkg2 = bridge_handle
        .produce_block(Some(bob_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("mine block 2");
    let cb2_txid = pkg2.block.transactions[0].txid().expect("cb2 txid");
    let cb2_entry = UtxoEntry {
        value: pkg2.block.transactions[0].body.outputs[0].value,
        recipient_pk_hash: bob_hash,
        height: 2,
    };

    let mut synced_2 = false;
    for _ in 0..40 {
        if validator_handle.status().await.expect("status b").height == 2 {
            synced_2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced_2, "Validator must sync Block 2 over CompactBlock");

    // Phase 1: gRPC SubmitTransaction on Bridge -> P2P Gossipsub -> Validator NodeActor.
    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("grpc addr"),
        GrpcState {
            handle: bridge_handle.clone(),
            kem_keypair: None,
            api_guard: None,
            metrics: metrics_a,
        },
    )
    .await
    .expect("spawn grpc");
    let mut client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");

    let mut tx_gossip = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![TxOut::standard(cb1_entry.value - 500, bob_hash)],
    );
    tx_gossip
        .sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign tx_gossip");

    let tx_trace_id = "44444444444444444444444444444444";
    let tx_tp = format!("00-{tx_trace_id}-4444444444444444-01");
    let mut submit_req = Request::new(SubmitTransactionRequest {
        tx_bytes: tx_gossip.serialize().expect("serialize tx_gossip"),
    });
    submit_req.metadata_mut().insert(
        "traceparent",
        MetadataValue::try_from(tx_tp.as_str()).expect("valid traceparent"),
    );
    client
        .submit_transaction(submit_req)
        .await
        .expect("grpc submit_transaction");

    let mut validator_cached = false;
    for _ in 0..40 {
        if validator_handle
            .get_mempool_info()
            .await
            .expect("mempool info")
            .count
            == 1
        {
            validator_cached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        validator_cached,
        "Validator must receive gRPC tx via P2P Gossipsub"
    );

    // Phase 2: Bridge produces Block 3 containing an unseen extra tx (Bob -> Alice)
    // under a distinct trace_id, forcing Validator into a CompactBlock miss ->
    // unicast GetBlockTxs -> Bridge p2p.sync.handle_request -> Validator node.apply_package.
    let mut tx_unseen = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb2_txid,
            vout: 0,
        }],
        vec![TxOut::standard(cb2_entry.value - 700, alice_hash)],
    );
    tx_unseen
        .sign_all_inputs(&[(&bob_seed, &cb2_entry)])
        .expect("sign tx_unseen");

    let block3_trace_id = "55555555555555555555555555555555";
    let block3_cx = WireTraceContext {
        trace_id: [0x55; 16],
        span_id: [0x55; 8],
        trace_flags: 0x01,
    }
    .to_remote_context()
    .expect("valid block3 remote context");
    let block3_span = tracing::info_span!("test.produce_block_unseen");
    let _ = block3_span.set_parent(block3_cx);

    let _pkg3 = bridge_handle
        .produce_block(Some(alice_hash), vec![tx_unseen], voters, [0u8; 32], 100)
        .instrument(block3_span)
        .await
        .expect("mine block 3");

    let mut synced_3 = false;
    for _ in 0..50 {
        if validator_handle.status().await.expect("status b").height == 3 {
            synced_3 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        synced_3,
        "Validator must recover unseen tx via unicast GetBlockTxs and commit Block 3"
    );

    tracer_provider.force_flush().expect("flush traces");
    let spans = exporter.get_finished_spans().expect("finished spans");

    let has_span = |tid: &str, name: &str| {
        spans
            .iter()
            .any(|s| s.span_context.trace_id().to_string() == tid && s.name == name)
    };
    let has_span_mode = |tid: &str, name: &str, mode: &str| {
        spans.iter().any(|s| {
            s.span_context.trace_id().to_string() == tid
                && s.name == name
                && s.attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "mode" && kv.value.as_str() == mode)
        })
    };

    assert!(
        has_span(tx_trace_id, "grpc.request"),
        "expected Bridge grpc.request span with trace_id {tx_trace_id}"
    );
    assert!(
        has_span(tx_trace_id, "p2p.gossip.recv"),
        "expected Validator p2p.gossip.recv span inheriting gRPC trace_id over TCP"
    );
    assert!(
        has_span_mode(tx_trace_id, "node.submit_transaction", "validator"),
        "expected Validator node.submit_transaction span inheriting gRPC trace_id"
    );

    assert!(
        has_span(block3_trace_id, "p2p.gossip.recv"),
        "expected Validator p2p.gossip.recv span for CompactBlock trace_id {block3_trace_id}"
    );
    assert!(
        has_span(block3_trace_id, "p2p.sync.handle_request"),
        "expected Bridge p2p.sync.handle_request span for unicast GetBlockTxs under {block3_trace_id}"
    );
    assert!(
        has_span_mode(block3_trace_id, "node.apply_package", "validator"),
        "expected Validator node.apply_package span after GetBlockTxs completion under {block3_trace_id}"
    );

    let prom_a = render_prometheus_metrics(&reg_a).expect("render prom bridge");
    let prom_b = render_prometheus_metrics(&reg_b).expect("render prom validator");

    assert!(prom_a.contains("qtreexo_p2p_peers_connected"));
    assert!(prom_a.contains("qtreexo_p2p_messages_total"));
    assert!(prom_a.contains(r#"protocol="gossipsub""#));
    assert!(prom_a.contains(r#"kind="get_block_txs""#));
    assert!(prom_a.contains("qtreexo_p2p_wire_bytes_total"));
    assert!(prom_a.contains(r#"encoding="compressed""#));
    assert!(prom_a.contains(r#"encoding="raw""#));

    assert!(prom_b.contains("qtreexo_p2p_peers_connected"));
    assert!(prom_b.contains("qtreexo_p2p_wire_bytes_total"));
    assert!(prom_b.contains("qtreexo_p2p_sync_rtt_seconds"));
    assert!(prom_b.contains(r#"protocol="sync_unicast""#));
    assert!(prom_b.contains(r#"kind="get_block_txs""#));
    assert!(prom_a.contains(r#"protocol="sync_unicast""#));

    grpc.shutdown();
    p2p_b.shutdown();
    p2p_a.shutdown();
    validator_handle.shutdown().await;
    bridge_handle.shutdown().await;
    let _ = mp_b.shutdown();
    let _ = mp_a.shutdown();
}

#[tokio::test]
async fn p2p_trace_propagation_disabled_by_default_ignores_remote_context() {
    assert!(
        !P2pConfig::default().trace_propagation,
        "P2P trace_propagation must stay disabled (opt-in) by default"
    );

    let (exporter, tracer_provider) = test_tracer();
    let db_a = TempDb::new("p2p_default_bridge");
    let db_b = TempDb::new("p2p_default_validator");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let (_reg_a, mp_a, metrics_a) = isolated_prometheus_metrics();
    let (reg_b, mp_b, metrics_b) = isolated_prometheus_metrics();

    let mut cfg_a = NodeConfig::bridge(&db_a.path);
    cfg_a.committee = Some(committee.clone());
    cfg_a.metrics = metrics_a.clone();
    let bridge_handle = spawn_node_actor(cfg_a).expect("spawn bridge");

    let mut cfg_b = NodeConfig::validator(&db_b.path);
    cfg_b.committee = Some(committee);
    cfg_b.metrics = metrics_b.clone();
    let validator_handle = spawn_node_actor(cfg_b).expect("spawn validator");

    // Sender enables trace_propagation = true while Validator keeps default (false).
    let mut p2p_a = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("listen addr a"),
            trace_propagation: true,
            metrics: metrics_a,
            ..P2pConfig::default()
        },
        bridge_handle.clone(),
    )
    .expect("spawn p2p_a");
    let addr_a = timeout(Duration::from_secs(5), p2p_a.wait_for_listen_addr())
        .await
        .expect("timeout addr A")
        .expect("addr A");

    let mut p2p_b = spawn_p2p(
        P2pConfig {
            listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("listen addr b"),
            bootstrap_peers: vec![addr_a],
            metrics: metrics_b,
            ..P2pConfig::default()
        },
        validator_handle.clone(),
    )
    .expect("spawn p2p_b");
    let _ = timeout(Duration::from_secs(5), p2p_b.wait_for_listen_addr())
        .await
        .expect("timeout addr B");

    assert!(
        timeout(Duration::from_secs(5), p2p_a.wait_for_peers(1))
            .await
            .expect("timeout peers A")
    );
    assert!(
        timeout(Duration::from_secs(5), p2p_b.wait_for_peers(1))
            .await
            .expect("timeout peers B")
    );
    tokio::time::sleep(Duration::from_millis(800)).await;

    // Mint Block 1 and ensure mixed-mode unwrapping delivers CompactBlock cleanly to Validator.
    let pkg1 = bridge_handle
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("mine block 1");
    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_entry = UtxoEntry {
        value: pkg1.block.transactions[0].body.outputs[0].value,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    let mut synced_1 = false;
    for _ in 0..40 {
        if validator_handle.status().await.expect("status b").height == 1 {
            synced_1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        synced_1,
        "Validator with default config must unwrap WireMessage::Traced in mixed mode"
    );

    // Bridge submits tx under trace_id = 6666... and wraps it in WireMessage::Traced.
    let mut tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![TxOut::standard(cb1_entry.value - 500, bob_hash)],
    );
    tx.sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign tx");

    let ignored_trace_id = "66666666666666666666666666666666";
    let ignored_cx = WireTraceContext {
        trace_id: [0x66; 16],
        span_id: [0x66; 8],
        trace_flags: 0x01,
    }
    .to_remote_context()
    .expect("valid remote context");
    let sender_span = tracing::info_span!("test.traced_sender_tx");
    let _ = sender_span.set_parent(ignored_cx);

    bridge_handle
        .submit_tx(tx.clone())
        .instrument(sender_span)
        .await
        .expect("submit tx on bridge");

    let mut cached = false;
    for _ in 0..40 {
        if validator_handle
            .get_mempool_info()
            .await
            .expect("mempool b")
            .count
            == 1
        {
            cached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        cached,
        "Validator must still accept the unwrapped Transaction into mempool"
    );

    // Anti-DoS test: deeply nested Traced layers (2,000x) must decode in O(1) stack depth without overflow
    // and live Gossipsub must reject nested Traced wrappers with invalid_nested_traced.
    let mut deep = WireMessage::NewTransaction(tx.clone());
    let deep_ctx = WireTraceContext {
        trace_id: [0x99; 16],
        span_id: [0x99; 8],
        trace_flags: 0x01,
    };
    for _ in 0..2_000 {
        deep = WireMessage::Traced {
            ctx: deep_ctx,
            payload: postcard::to_allocvec(&deep).expect("encode layer"),
        };
    }
    let deep_wire = encode_wire_message(&deep).expect("compress deep traced wire");
    assert!(matches!(
        decode_wire_message(&deep_wire).expect("O(1) stack decode"),
        WireMessage::Traced { .. }
    ));

    let inner_traced = WireMessage::Traced {
        ctx: WireTraceContext {
            trace_id: [0x88; 16],
            span_id: [0x88; 8],
            trace_flags: 0x01,
        },
        payload: postcard::to_allocvec(&WireMessage::NewTransaction(tx)).expect("encode inner tx"),
    };
    let nested = WireMessage::Traced {
        ctx: WireTraceContext {
            trace_id: [0x77; 16],
            span_id: [0x77; 8],
            trace_flags: 0x01,
        },
        payload: postcard::to_allocvec(&inner_traced).expect("encode nested inner"),
    };
    p2p_a
        .publish_message(TOPIC_TX, &nested)
        .await
        .expect("publish nested traced message");

    let mut rejected_nested = false;
    for _ in 0..40 {
        let prom_b = render_prometheus_metrics(&reg_b).expect("render prom b");
        if prom_b.contains(r#"kind="invalid_nested_traced""#) {
            rejected_nested = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        rejected_nested,
        "Validator must reject recursive WireMessage::Traced and increment invalid_nested_traced"
    );

    tracer_provider.force_flush().expect("flush traces");
    let spans = exporter.get_finished_spans().expect("finished spans");

    assert!(
        spans.iter().any(|s| {
            s.span_context.trace_id().to_string() == ignored_trace_id
                && s.name == "node.submit_transaction"
                && s.attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "mode" && kv.value.as_str() == "bridge")
        }),
        "expected Bridge node.submit_transaction span under {ignored_trace_id}"
    );
    assert!(
        !spans.iter().any(|s| {
            s.span_context.trace_id().to_string() == ignored_trace_id
                && s.name == "p2p.gossip.recv"
        }),
        "Validator with trace_propagation=false MUST ignore Bridge remote trace_id {ignored_trace_id} in p2p.gossip.recv"
    );
    assert!(
        !spans.iter().any(|s| {
            s.span_context.trace_id().to_string() == ignored_trace_id
                && s.name == "node.submit_transaction"
                && s.attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "mode" && kv.value.as_str() == "validator")
        }),
        "Validator NodeActor MUST NOT inherit remote trace_id {ignored_trace_id} when trace_propagation=false"
    );
    assert!(
        !spans.iter().any(|s| {
            let tid = s.span_context.trace_id().to_string();
            tid == "77777777777777777777777777777777" || tid == "88888888888888888888888888888888"
        }),
        "nested Traced envelopes must never create spans with injected trace IDs"
    );

    p2p_b.shutdown();
    p2p_a.shutdown();
    validator_handle.shutdown().await;
    bridge_handle.shutdown().await;
    let _ = mp_b.shutdown();
    let _ = mp_a.shutdown();
}
