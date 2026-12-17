use blockchain::adapters::api_guard::{ApiGuard, ApiGuardConfig};
use blockchain::adapters::grpc_api::proto::qtreexo_node_client::QtreexoNodeClient;
use blockchain::adapters::grpc_api::proto::{GetStatusRequest, SubmitTransactionRequest};
use blockchain::adapters::grpc_api::{GrpcState, spawn_grpc_server};
use blockchain::adapters::node_actor::{NodeConfig, spawn_node_actor};
use blockchain::adapters::observability::{
    QtreexoMetrics, render_prometheus_metrics, spawn_metrics_server,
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tonic::metadata::MetadataValue;
use tonic::transport::Endpoint;
use tonic::{Code, Request};
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_reflection::pb::v1::ServerReflectionRequest;
use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient;
use tonic_reflection::pb::v1::server_reflection_request::MessageRequest;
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
