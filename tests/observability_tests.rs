use blockchain::adapters::api_guard::{ApiGuard, ApiGuardConfig};
use blockchain::adapters::grpc_api::proto::qtreexo_node_client::QtreexoNodeClient;
use blockchain::adapters::grpc_api::proto::{
    GetEpochZkProofRequest, GetStatusRequest, SubmitTransactionRequest, VerifyEpochZkProofRequest,
};
use blockchain::adapters::grpc_api::{GrpcState, spawn_grpc_server};
use blockchain::adapters::node_actor::{
    NodeConfig, NodeHandle, spawn_node_actor, spawn_zk_prover_worker,
};
use blockchain::adapters::observability::{
    QtreexoMetrics, WireTraceContext, render_prometheus_metrics, spawn_metrics_server,
};
use blockchain::adapters::p2p_network::{
    P2pConfig, TOPIC_TX, WireMessage, decode_wire_message, encode_wire_message, spawn_p2p,
};
use blockchain::adapters::plonky3_prover::Plonky3BlockProver;
use blockchain::adapters::rest_api::{RpcState, spawn_rpc_server};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{
    CommitteeConfig, DEFAULT_CHAIN_ID, OutPoint, Transaction, TxOut, UtxoEntry,
};
use blockchain::ports::zk_prover::ZkEpochProof;
use opentelemetry::global;
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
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
    let (status, _, _) = http_request_with_headers(
        rpc.local_addr,
        "GET",
        "/health",
        &[("traceparent", &rest_tp)],
        None,
    )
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

    // The client gets the response before the actor thread drops its clone of the
    // `grpc.request` span (see `wait_for_exported_spans`), so wait for the exporter.
    let spans = wait_for_exported_spans(
        exporter,
        tracer_provider,
        &[
            (rest_trace_id, "rest.request", None),
            (grpc_trace_id, "grpc.request", None),
            (tx_trace_id, "grpc.request", None),
            (tx_trace_id, "node.submit_transaction", None),
        ],
        Duration::from_secs(10),
    )
    .await;

    let has_span = |tid: &str, name: &str| span_exported(&spans, tid, name, None);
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

    let metrics_srv = spawn_metrics_server("127.0.0.1:0".parse().expect("addr"), registry.clone())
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
    let tx_json = format!(
        r#"{{"tx_hex":"{}"}}"#,
        hex::encode(tx.serialize().expect("ser"))
    );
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

    let metrics_srv = spawn_metrics_server("127.0.0.1:0".parse().expect("addr"), registry.clone())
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
    let mut authed_node =
        QtreexoNodeClient::with_interceptor(channel, move |mut req: Request<()>| {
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

    // `height == 3` becomes visible at commit, before every span of that flow has closed
    // (see `wait_for_exported_spans`), so wait for the exporter instead of one snapshot.
    let expected: [(&str, &str, Option<&str>); 6] = [
        (tx_trace_id, "grpc.request", None),
        (tx_trace_id, "p2p.gossip.recv", None),
        (tx_trace_id, "node.submit_transaction", Some("validator")),
        (block3_trace_id, "p2p.gossip.recv", None),
        (block3_trace_id, "p2p.sync.handle_request", None),
        (block3_trace_id, "node.apply_package", Some("validator")),
    ];
    let spans = wait_for_exported_spans(
        exporter,
        tracer_provider,
        &expected,
        Duration::from_secs(10),
    )
    .await;

    let has_span = |tid: &str, name: &str| span_exported(&spans, tid, name, None);
    let has_span_mode =
        |tid: &str, name: &str, mode: &str| span_exported(&spans, tid, name, Some(mode));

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
            s.span_context.trace_id().to_string() == ignored_trace_id && s.name == "p2p.gossip.recv"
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

// ---------------------------------------------------------------------------
// Marco 4C: ZK-STARK observability (traces, metrics, closed label sets)
// ---------------------------------------------------------------------------

fn prom_lines<'a>(prom: &'a str, metric: &str) -> Vec<&'a str> {
    prom.lines()
        .filter(|l| l.starts_with(metric) && l[metric.len()..].starts_with(['{', ' ']))
        .collect()
}

fn prom_has(prom: &str, metric: &str, labels: &[&str]) -> bool {
    prom_lines(prom, metric)
        .iter()
        .any(|l| labels.iter().all(|lbl| l.contains(lbl)))
}

fn prom_value(prom: &str, metric: &str, labels: &[&str]) -> Option<f64> {
    prom_lines(prom, metric)
        .into_iter()
        .find(|l| labels.iter().all(|lbl| l.contains(lbl)))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.trim().parse::<f64>().ok())
}

async fn wait_for_prom_value(
    reg: &Registry,
    metric: &str,
    labels: &[&str],
    expected: f64,
) -> String {
    for _ in 0..200 {
        let prom = render_prometheus_metrics(reg).expect("render prometheus");
        if prom_value(&prom, metric, labels) == Some(expected) {
            return prom;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let prom = render_prometheus_metrics(reg).expect("render prometheus");
    panic!("timed out waiting for {metric}{labels:?} == {expected}\n{prom}");
}

async fn wait_for_epoch_proof(handle: &NodeHandle, start: u64, end: u64) -> ZkEpochProof {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(p) = handle
            .get_zk_epoch_proof(start, end)
            .await
            .expect("get epoch proof")
        {
            return p;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for background epoch proof {start}..={end}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Whether a finished span `name` exists in trace `trace_id` (optionally with `mode` attribute).
fn span_exported(spans: &[SpanData], trace_id: &str, name: &str, mode: Option<&str>) -> bool {
    spans.iter().any(|s| {
        s.span_context.trace_id().to_string() == trace_id
            && s.name == name
            && mode.is_none_or(|m| {
                s.attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == "mode" && kv.value.as_str() == m)
            })
    })
}

/// Polls the in-memory exporter until every `(trace_id, span name, mode)` in `expected` has
/// been exported, or `timeout` elapses, and returns the latest snapshot.
///
/// A span is exported only when its last handle drops. Callers of `NodeHandle` hand a clone
/// of their current span to the actor thread (`TracedCommand`), which releases it only after
/// replying, so a `grpc.request` / `p2p.gossip.recv` span can close a few ms *after* the
/// client already observed the response or the committed height. Under parallel test load
/// that gap is visible, so telemetry assertions must not rely on a single snapshot.
async fn wait_for_exported_spans(
    exporter: &InMemorySpanExporter,
    provider: &SdkTracerProvider,
    expected: &[(&str, &str, Option<&str>)],
    timeout: Duration,
) -> Vec<SpanData> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        provider.force_flush().expect("flush traces");
        let spans = exporter.get_finished_spans().expect("finished spans");
        let all_present = expected
            .iter()
            .all(|(tid, name, mode)| span_exported(&spans, tid, name, *mode));
        if all_present || tokio::time::Instant::now() >= deadline {
            return spans;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn spans_in_trace<'a>(spans: &'a [SpanData], trace_id: &str) -> Vec<&'a SpanData> {
    spans
        .iter()
        .filter(|s| s.span_context.trace_id().to_string() == trace_id)
        .collect()
}

fn zk_test_config(
    db: &TempDb,
    committee: CommitteeConfig,
    metrics: Arc<QtreexoMetrics>,
    epoch_blocks: u64,
) -> NodeConfig {
    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    cfg.metrics = metrics;
    cfg.zk_prover = Some(Arc::new(Plonky3BlockProver::new()));
    cfg.zk_epoch_blocks = epoch_blocks;
    cfg
}

#[tokio::test]
async fn zk_trace_context_survives_spawn_blocking_on_rest() {
    let (exporter, tracer_provider) = test_tracer();
    let db = TempDb::new("zk_trace_rest");
    let (committee, voters) = build_bft_committee();
    let (_, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();

    let (_reg, meter_provider, metrics) = isolated_prometheus_metrics();
    let handle = spawn_node_actor(zk_test_config(&db, committee, metrics.clone(), 64))
        .expect("spawn bridge");
    handle
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 1");

    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        RpcState {
            handle: handle.clone(),
            kem_keypair: None,
            api_guard: None,
            metrics,
            prometheus_registry: None,
        },
    )
    .await
    .expect("spawn rpc");

    let trace_id = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    let tp = format!("00-{trace_id}-5a5a5a5a5a5a5a5a-01");
    let (status, _, body) = http_request_with_headers(
        rpc.local_addr,
        "POST",
        "/blocks/1/zk-proof",
        &[("traceparent", &tp)],
        None,
    )
    .await;
    assert_eq!(status, 200, "unexpected POST /blocks/1/zk-proof: {body}");

    let expected_names = [
        "rest.request",
        "zk.block.prove",
        "zk.block.build_trace",
        "zk.block.stark_prove",
        "zk.block.compress_zstd",
        "zk.block.verify",
        "zk.block.decompress_zstd",
        "zk.block.stark_verify",
    ];
    // `rest.request` can close just after the HTTP response (see `wait_for_exported_spans`).
    let expected: Vec<(&str, &str, Option<&str>)> = expected_names
        .iter()
        .map(|n| (trace_id, *n, None))
        .collect();
    let spans = wait_for_exported_spans(
        exporter,
        tracer_provider,
        &expected,
        Duration::from_secs(10),
    )
    .await;
    let in_trace = spans_in_trace(&spans, trace_id);

    for name in expected_names {
        assert!(
            in_trace.iter().any(|s| s.name == name),
            "expected span {name} under REST trace {trace_id}; got {:?}",
            in_trace
                .iter()
                .map(|s| s.name.to_string())
                .collect::<Vec<_>>()
        );
    }

    // Parent/child relationship must be preserved across tokio::task::spawn_blocking.
    let prove = in_trace
        .iter()
        .find(|s| s.name == "zk.block.prove")
        .expect("prove span");
    let stark = in_trace
        .iter()
        .find(|s| s.name == "zk.block.stark_prove")
        .expect("stark_prove span");
    assert_eq!(
        stark.parent_span_id,
        prove.span_context.span_id(),
        "stark_prove must be a direct child of zk.block.prove across spawn_blocking"
    );

    rpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}

#[tokio::test]
async fn zk_worker_links_to_block_commit_trace_instead_of_parenting() {
    let (exporter, tracer_provider) = test_tracer();
    let db = TempDb::new("zk_worker_link");
    let (committee, voters) = build_bft_committee();
    let (_, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();

    let (_reg, meter_provider, metrics) = isolated_prometheus_metrics();
    let handle =
        spawn_node_actor(zk_test_config(&db, committee, metrics, 2)).expect("spawn bridge");
    let worker = spawn_zk_prover_worker(handle.clone());

    let commit_trace_1 = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    let commit_trace_2 = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
    for (height, byte) in [(1u64, 0xA1u8), (2u64, 0xB2u8)] {
        let cx = WireTraceContext {
            trace_id: [byte; 16],
            span_id: [byte; 8],
            trace_flags: 0x01,
        }
        .to_remote_context()
        .expect("valid remote context");
        let span = tracing::info_span!("test.commit_block", height);
        let _ = span.set_parent(cx);
        handle
            .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
            .instrument(span)
            .await
            .expect("produce block");
    }

    wait_for_epoch_proof(&handle, 1, 2).await;

    // The worker job span ends slightly after the epoch proof is persisted: poll exported spans.
    let mut job_for_block_2: Option<SpanData> = None;
    for _ in 0..200 {
        tracer_provider.force_flush().expect("flush traces");
        let spans = exporter.get_finished_spans().expect("finished spans");
        job_for_block_2 = spans
            .iter()
            .find(|s| {
                s.name == "zk.worker.on_block_committed"
                    && s.links
                        .iter()
                        .any(|l| l.span_context.trace_id().to_string() == commit_trace_2)
            })
            .cloned();
        if job_for_block_2.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let job = job_for_block_2.expect("worker job span linked to block 2 commit trace");
    let job_trace = job.span_context.trace_id().to_string();
    assert_ne!(
        job_trace, commit_trace_2,
        "worker job must start its own trace (link), not become a child of the commit span"
    );
    assert_ne!(job_trace, commit_trace_1);

    let spans = exporter.get_finished_spans().expect("finished spans");
    let in_job = spans_in_trace(&spans, &job_trace);
    for name in [
        "zk.block.prove",
        "zk.epoch.prove",
        "zk.epoch.build_trace",
        "zk.epoch.stark_prove",
        "zk.epoch.compress_zstd",
        "zk.accumulator.extract_witness",
    ] {
        assert!(
            in_job.iter().any(|s| s.name == name),
            "expected span {name} in worker trace {job_trace}; got {:?}",
            in_job
                .iter()
                .map(|s| s.name.to_string())
                .collect::<Vec<_>>()
        );
    }

    worker.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}

#[tokio::test]
async fn zk_metrics_reasons_qtrz_counter_rollback_and_closed_label_sets() {
    let db = TempDb::new("zk_metrics");
    let (committee, voters) = build_bft_committee();
    let (_, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();

    let (reg, meter_provider, metrics) = isolated_prometheus_metrics();
    let handle =
        spawn_node_actor(zk_test_config(&db, committee, metrics.clone(), 2)).expect("spawn bridge");
    let worker = spawn_zk_prover_worker(handle.clone());

    let mut grpc_state = GrpcState::new(handle.clone(), None);
    grpc_state.metrics = metrics;
    let grpc = spawn_grpc_server("127.0.0.1:0".parse().expect("addr"), grpc_state)
        .await
        .expect("spawn grpc");

    for _ in 0..2 {
        handle
            .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
            .await
            .expect("produce block");
    }
    let epoch_proof = wait_for_epoch_proof(&handle, 1, 2).await;

    // Gauges: leaves/live UTXOs/last proven heights before rollback.
    let prom = wait_for_prom_value(
        &reg,
        "qtreexo_zk_last_proven_height",
        &["kind=\"epoch\""],
        2.0,
    )
    .await;
    assert_eq!(
        prom_value(&prom, "qtreexo_zk_accumulator_leaves", &[]),
        Some(2.0)
    );
    assert_eq!(
        prom_value(&prom, "qtreexo_zk_accumulator_live_utxos", &[]),
        Some(2.0)
    );

    // Cache hit on a second request for an already persisted block proof.
    handle
        .prove_block_at_height(2)
        .await
        .expect("cached block proof");

    // Valid + invalid verification through the public gRPC surface.
    handle
        .verify_zk_epoch_proof(epoch_proof.clone())
        .await
        .expect("valid epoch proof verifies");
    let mut client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");
    let got = client
        .get_epoch_zk_proof(GetEpochZkProofRequest {
            start_height: 1,
            end_height: 2,
            generate_if_missing: false,
        })
        .await
        .expect("get epoch proof")
        .into_inner();
    let mut bad: ZkEpochProof = postcard::from_bytes(&got.proof_bytes).expect("decode proof");
    let mid = bad.proof_bytes.len() / 2;
    bad.proof_bytes[mid] ^= 0x01;
    let verdict = client
        .verify_epoch_zk_proof(VerifyEpochZkProofRequest {
            proof_bytes: postcard::to_allocvec(&bad).expect("encode bad proof"),
        })
        .await
        .expect("verify rpc")
        .into_inner();
    assert!(!verdict.valid);

    // QTRZ (epoch proof ends here) vs QTRX fallback (no epoch ends at height 1).
    let qtrz = handle
        .build_anchor_commitment(Some(2))
        .await
        .expect("qtrz commitment");
    assert!(qtrz.zk_anchor.is_some());
    let qtrx = handle
        .build_anchor_commitment(Some(1))
        .await
        .expect("qtrx commitment");
    assert!(qtrx.zk_anchor.is_none());

    let prom = render_prometheus_metrics(&reg).expect("render prometheus");
    assert!(prom_has(
        &prom,
        "qtreexo_zk_proofs_total",
        &["kind=\"block\"", "result=\"generated\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_zk_proofs_total",
        &["kind=\"epoch\"", "result=\"generated\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_zk_proofs_total",
        &["kind=\"block\"", "result=\"cache_hit\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_zk_verifications_total",
        &["kind=\"epoch\"", "result=\"valid\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_zk_verifications_total",
        &["kind=\"epoch\"", "result=\"invalid\"", "reason=\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_zk_verifications_total",
        &["kind=\"pre_anchor\"", "result=\"valid\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_l1_anchors_total",
        &["format=\"qtrz\"", "result=\"ok\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_l1_anchors_total",
        &["format=\"qtrx\"", "result=\"ok\""]
    ));
    assert!(prom_has(
        &prom,
        "qtreexo_actor_command_duration_seconds_count",
        &["command=\"build_zk_epoch_witness\""]
    ));
    for histogram in [
        "qtreexo_zk_gate_wait_seconds_count",
        "qtreexo_zk_verification_duration_seconds_count",
        "qtreexo_zk_trace_rows_count",
        "qtreexo_zk_accumulator_apply_duration_seconds_count",
    ] {
        assert!(
            !prom_lines(&prom, histogram).is_empty(),
            "missing histogram {histogram}\n{prom}"
        );
    }
    // RAII guards must leave queue/in-flight gauges balanced at zero.
    assert_eq!(prom_value(&prom, "qtreexo_zk_gate_waiters", &[]), Some(0.0));
    for line in prom_lines(&prom, "qtreexo_zk_prover_inflight") {
        assert!(
            line.trim_end().ends_with(" 0"),
            "unbalanced inflight: {line}"
        );
    }

    // Cardinality guard: ZK/anchor labels only ever take values from closed sets.
    let allowed: [(&str, &[&str]); 4] = [
        ("kind", &["block", "epoch", "pre_anchor"]),
        (
            "result",
            &["generated", "cache_hit", "valid", "invalid", "error", "ok"],
        ),
        (
            "reason",
            &[
                "invalid_witness",
                "proving",
                "verification",
                "serialization",
                "compression",
                "not_configured",
                "block_not_found",
            ],
        ),
        ("format", &["qtrx", "qtrz"]),
    ];
    for line in prom.lines().filter(|l| {
        l.starts_with("qtreexo_zk_")
            || l.starts_with("qtreexo_l1_anchors")
            || l.starts_with("qtreexo_actor_command")
    }) {
        let Some((_, rest)) = line.split_once('{') else {
            continue;
        };
        let Some((labels, _)) = rest.split_once('}') else {
            continue;
        };
        for pair in labels.split(',') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let v = v.trim_matches('"');
            if let Some((_, set)) = allowed.iter().find(|(name, _)| *name == k) {
                assert!(
                    set.contains(&v),
                    "label {k}=\"{v}\" outside closed set in: {line}"
                );
            }
            if k == "command" {
                assert!(
                    v.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                    "unexpected command label {v}"
                );
            }
        }
    }

    // Rollback must refresh accumulator gauges and clamp the last-proven heights.
    handle.rollback_tip().await.expect("rollback block 2");
    let prom = render_prometheus_metrics(&reg).expect("render prometheus");
    assert_eq!(
        prom_value(&prom, "qtreexo_zk_accumulator_leaves", &[]),
        Some(1.0)
    );
    assert_eq!(
        prom_value(&prom, "qtreexo_zk_accumulator_live_utxos", &[]),
        Some(1.0)
    );
    assert_eq!(
        prom_value(&prom, "qtreexo_zk_last_proven_height", &["kind=\"epoch\""]),
        Some(1.0)
    );
    assert_eq!(
        prom_value(&prom, "qtreexo_zk_last_proven_height", &["kind=\"block\""]),
        Some(1.0)
    );

    worker.shutdown();
    grpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}
