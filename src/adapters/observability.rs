use crate::ports::zk_prover::ZkProverError;
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter, UpDownCounter};
use opentelemetry::propagation::Extractor;
use opentelemetry::trace::{
    SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState, TracerProvider as _,
};
use opentelemetry::{Context, KeyValue, global};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{
    Compression, LogExporter, MetricExporter, SpanExporter, WithExportConfig, WithTonicConfig,
};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use prometheus::{Registry, TextEncoder};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::metadata::{KeyRef, MetadataMap};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("failed to build OpenTelemetry exporter: {0}")]
    Exporter(String),
    #[error("failed to initialize tracing subscriber: {0}")]
    SubscriberInit(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Pretty,
    Json,
}

impl FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" | "text" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unsupported log format '{other}' (expected pretty|json)"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TelemetryConfig {
    pub service_name: String,
    pub node_mode: String,
    pub chain_id: u32,
    pub log_format: LogFormat,
    pub log_filter: String,
    pub otlp_endpoint: Option<String>,
    pub enable_prometheus: bool,
}

impl TelemetryConfig {
    pub fn default_with_mode(node_mode: impl Into<String>, chain_id: u32) -> Self {
        Self {
            service_name: "qtreexo-node".to_string(),
            node_mode: node_mode.into(),
            chain_id,
            log_format: LogFormat::Pretty,
            log_filter: "info,blockchain=info,libp2p=warn,hyper=warn,h2=warn".to_string(),
            otlp_endpoint: None,
            enable_prometheus: false,
        }
    }
}

/// Histogram buckets (seconds) for sub-second operations: verification, accumulator apply, actor commands.
const FAST_OP_BUCKETS_SECS: [f64; 14] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
/// Histogram buckets (seconds) for queueing behind the single-flight proving gate.
const GATE_WAIT_BUCKETS_SECS: [f64; 12] = [
    0.01, 0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0,
];
/// Histogram buckets for STARK trace heights (`2^k` rows).
const TRACE_ROWS_BUCKETS: [f64; 9] = [
    16.0, 64.0, 256.0, 1024.0, 4096.0, 16384.0, 65536.0, 262144.0, 1048576.0,
];

/// Closed set of proof kinds used as a low-cardinality Prometheus label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZkKind {
    Block,
    Epoch,
    PreAnchor,
}

impl ZkKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Epoch => "epoch",
            Self::PreAnchor => "pre_anchor",
        }
    }
}

/// Closed set of outcomes used as a low-cardinality Prometheus label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZkResult {
    Generated,
    CacheHit,
    Valid,
    Invalid,
    Error,
}

impl ZkResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generated => "generated",
            Self::CacheHit => "cache_hit",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Error => "error",
        }
    }
}

/// Closed set of failure reasons, one per `ZkProverError` variant (never client-controlled text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZkReason {
    InvalidWitness,
    Proving,
    Verification,
    Serialization,
    Compression,
    NotConfigured,
    BlockNotFound,
}

impl ZkReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidWitness => "invalid_witness",
            Self::Proving => "proving",
            Self::Verification => "verification",
            Self::Serialization => "serialization",
            Self::Compression => "compression",
            Self::NotConfigured => "not_configured",
            Self::BlockNotFound => "block_not_found",
        }
    }

    pub fn from_error(err: &ZkProverError) -> Self {
        match err {
            ZkProverError::NotConfigured(_) => Self::NotConfigured,
            ZkProverError::BlockNotFound(_) => Self::BlockNotFound,
            ZkProverError::InvalidWitness(_) => Self::InvalidWitness,
            ZkProverError::Proving(_) => Self::Proving,
            ZkProverError::Verification(_) => Self::Verification,
            ZkProverError::Serialization(_) => Self::Serialization,
            ZkProverError::Compression(_) => Self::Compression,
        }
    }

    /// Classifies a verification failure: malformed or forged proofs are `invalid`,
    /// everything else (e.g. prover not configured) is an internal `error`.
    pub fn verification_outcome(err: &ZkProverError) -> (ZkResult, Self) {
        let reason = Self::from_error(err);
        let result = match reason {
            Self::Verification | Self::Serialization | Self::Compression | Self::InvalidWitness => {
                ZkResult::Invalid
            }
            _ => ZkResult::Error,
        };
        (result, reason)
    }
}

/// Closed set of Bitcoin L1 anchor formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorFormat {
    Qtrx,
    Qtrz,
}

impl AnchorFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qtrx => "qtrx",
            Self::Qtrz => "qtrz",
        }
    }
}

/// Centralized OpenTelemetry metric instruments exported via both OTLP and Prometheus `/metrics`.
///
/// Note on naming: OpenTelemetry metric names use dot-separated identifiers without `_total`;
/// `opentelemetry-prometheus` automatically maps dots to `_`, unit `"s"` to `_seconds`, and monotonic
/// counters to `*_total` (e.g., `qtreexo.tx.submitted` -> `qtreexo_tx_submitted_total`).
#[derive(Clone)]
pub struct QtreexoMetrics {
    chain_height: Gauge<u64>,
    utxo_count: Gauge<u64>,
    mempool_txs: Gauge<u64>,
    block_commit_duration_seconds: Histogram<f64>,
    tx_submitted_total: Counter<u64>,
    bft_round_changes_total: Counter<u64>,
    bft_blocks_committed_total: Counter<u64>,
    p2p_compact_block_misses_total: Counter<u64>,
    l1_anchor_height: Gauge<u64>,
    l1_pegouts_committed_total: Counter<u64>,
    l1_pegin_rejected_vault_total: Counter<u64>,
    l1_anchor_conflicts_total: Counter<u64>,
    l1_anchor_gap_blocks: Gauge<u64>,
    l1_anchor_recoveries_total: Counter<u64>,
    l1_anchor_ahead_of_tip: Gauge<u64>,
    l1_anchors_indexed: Gauge<u64>,
    api_requests_total: Counter<u64>,
    api_request_duration_seconds: Histogram<f64>,
    api_rejected_total: Counter<u64>,
    p2p_peers_connected: Gauge<u64>,
    p2p_kad_routing_table_peers: Gauge<u64>,
    p2p_connections_active: Gauge<u64>,
    p2p_messages_total: Counter<u64>,
    p2p_wire_bytes_total: Counter<u64>,
    p2p_sync_rtt_seconds: Histogram<f64>,
    zk_prove_duration_seconds: Histogram<f64>,
    zk_verify_duration_seconds: Histogram<f64>,
    zk_proof_bytes: Gauge<u64>,
    zk_epoch_prove_duration_seconds: Histogram<f64>,
    zk_epoch_proof_bytes: Gauge<u64>,
    zk_accumulator_leaves: Gauge<u64>,
    zk_proofs_total: Counter<u64>,
    zk_verifications_total: Counter<u64>,
    zk_verification_duration_seconds: Histogram<f64>,
    zk_gate_wait_seconds: Histogram<f64>,
    zk_gate_waiters: UpDownCounter<i64>,
    zk_prover_inflight: UpDownCounter<i64>,
    zk_last_proven_height: Gauge<u64>,
    zk_worker_lagged_total: Counter<u64>,
    zk_trace_rows: Histogram<u64>,
    zk_accumulator_live_utxos: Gauge<u64>,
    zk_accumulator_apply_duration_seconds: Histogram<f64>,
    zk_checkpoint_bytes: Gauge<u64>,
    l1_anchors_total: Counter<u64>,
    l1_anchor_signatures_total: Counter<u64>,
    l1_anchor_signers_valid: Gauge<u64>,
    l1_anchor_signers_below_threshold: Gauge<u64>,
    signer_requests_total: Counter<u64>,
    p2p_secure_handshakes_total: Counter<u64>,
    actor_command_duration_seconds: Histogram<f64>,
    zk_last_proven_block: Arc<AtomicU64>,
    zk_last_proven_epoch: Arc<AtomicU64>,
}

impl QtreexoMetrics {
    pub fn from_meter(meter: &Meter) -> Self {
        Self {
            chain_height: meter
                .u64_gauge("qtreexo.chain.height")
                .with_description("Current L2 chain tip height")
                .build(),
            utxo_count: meter
                .u64_gauge("qtreexo.utxo.count")
                .with_description("Current live UTXO count (0 on stateless Validator)")
                .build(),
            mempool_txs: meter
                .u64_gauge("qtreexo.mempool.txs")
                .with_description("Current pending transactions in mempool")
                .build(),
            block_commit_duration_seconds: meter
                .f64_histogram("qtreexo.block.commit.duration")
                .with_unit("s")
                .with_description("End-to-end block validation and ACID commit duration")
                .build(),
            tx_submitted_total: meter
                .u64_counter("qtreexo.tx.submitted")
                .with_description("Total transactions submitted across RPC/gRPC/P2P")
                .build(),
            bft_round_changes_total: meter
                .u64_counter("qtreexo.bft.round.changes")
                .with_description("Total BFT view-changes or equivocations detected")
                .build(),
            bft_blocks_committed_total: meter
                .u64_counter("qtreexo.bft.blocks.committed")
                .with_description("Total blocks committed by BFT quorum")
                .build(),
            p2p_compact_block_misses_total: meter
                .u64_counter("qtreexo.p2p.compact.block.misses")
                .with_description("CompactBlock reconstructions requiring GetBlockTxs fetch")
                .build(),
            l1_anchor_height: meter
                .u64_gauge("qtreexo.l1.anchor.height")
                .with_description("Latest Bitcoin L1 height observed/anchored by tip")
                .build(),
            l1_pegouts_committed_total: meter
                .u64_counter("qtreexo.l1.pegouts.committed")
                .with_description("Total L2 Peg-Out burn receipts committed")
                .build(),
            l1_pegin_rejected_vault_total: meter
                .u64_counter("qtreexo.l1.pegin.expired_vault")
                .with_description(
                    "QPI1 deposits seen on a vault that did not accept deposits at their L1 height",
                )
                .build(),
            l1_anchor_conflicts_total: meter
                .u64_counter("qtreexo.l1.anchor.conflicts")
                .with_description(
                    "Authorized L1 anchors (or checkpoints) contradicting a block this node holds",
                )
                .build(),
            l1_anchor_gap_blocks: meter
                .u64_gauge("qtreexo.l1.anchor.gap_blocks")
                .with_description("L2 blocks between the tip and the newest L1-anchored height")
                .build(),
            l1_anchor_recoveries_total: meter
                .u64_counter("qtreexo.l1.anchor.recoveries")
                .with_description(
                    "Bitcoin recovery transactions that replaced the anchor signers (R7)",
                )
                .build(),
            l1_anchor_ahead_of_tip: meter
                .u64_gauge("qtreexo.l1.anchor.ahead_of_tip")
                .with_description(
                    "Quarantined anchors above the tip: anchor signer keys were misused (R7)",
                )
                .build(),
            l1_anchors_indexed: meter
                .u64_gauge("qtreexo.l1.anchors.indexed")
                .with_description("L2 heights with an authorized, mature L1 anchor")
                .build(),
            api_requests_total: meter
                .u64_counter("qtreexo.api.requests")
                .with_description("Total REST and gRPC API requests handled")
                .build(),
            api_request_duration_seconds: meter
                .f64_histogram("qtreexo.api.request.duration")
                .with_unit("s")
                .with_description("REST and gRPC API request handling latency")
                .build(),
            api_rejected_total: meter
                .u64_counter("qtreexo.api.rejected")
                .with_description("Total API requests rejected by auth or rate limiter")
                .build(),
            p2p_peers_connected: meter
                .u64_gauge("qtreexo.p2p.peers.connected")
                .with_description("Current number of connected P2P peers")
                .build(),
            p2p_kad_routing_table_peers: meter
                .u64_gauge("qtreexo.p2p.kad.routing_table.peers")
                .with_description("Peers in the Kademlia routing table (0 when kad is off)")
                .build(),
            p2p_connections_active: meter
                .u64_gauge("qtreexo.p2p.connections.active")
                .with_description(
                    "Active P2P transport connections partitioned by transport (tcp/quic)",
                )
                .build(),
            p2p_messages_total: meter
                .u64_counter("qtreexo.p2p.messages")
                .with_description(
                    "Total P2P messages handled across gossipsub, unicast sync and mDNS",
                )
                .build(),
            p2p_wire_bytes_total: meter
                .u64_counter("qtreexo.p2p.wire.bytes")
                .with_description("Total P2P wire bytes before/after zstd compression")
                .build(),
            p2p_sync_rtt_seconds: meter
                .f64_histogram("qtreexo.p2p.sync.rtt")
                .with_unit("s")
                .with_description("Round-trip latency of unicast /qtreexo/sync/1.0.0 TCP requests")
                .build(),
            zk_prove_duration_seconds: meter
                .f64_histogram("qtreexo.zk.prove.duration")
                .with_unit("s")
                .with_description("Time spent proving block state transitions with Plonky3")
                .build(),
            zk_verify_duration_seconds: meter
                .f64_histogram("qtreexo.zk.verify.duration")
                .with_unit("s")
                .with_description("Time spent verifying Plonky3 STARK block proofs")
                .build(),
            zk_proof_bytes: meter
                .u64_gauge("qtreexo.zk.proof.bytes")
                .with_description("Compressed Plonky3 ZK-STARK proof size in bytes")
                .build(),
            zk_epoch_prove_duration_seconds: meter
                .f64_histogram("qtreexo.zk.epoch.prove.duration")
                .with_unit("s")
                .with_description(
                    "Time spent proving multi-block Merkle epoch transitions with Plonky3",
                )
                .build(),
            zk_epoch_proof_bytes: meter
                .u64_gauge("qtreexo.zk.epoch.proof.bytes")
                .with_description(
                    "Compressed Plonky3 ZK-STARK multi-block epoch proof size in bytes",
                )
                .build(),
            zk_accumulator_leaves: meter
                .u64_gauge("qtreexo.zk.accumulator.leaves")
                .with_description(
                    "Monotonic leaf count in the dual Poseidon2 UTXO Merkle accumulator",
                )
                .build(),
            zk_proofs_total: meter
                .u64_counter("qtreexo.zk.proofs")
                .with_description(
                    "ZK-STARK proof requests by kind and result (generated, cache_hit, error)",
                )
                .build(),
            zk_verifications_total: meter
                .u64_counter("qtreexo.zk.verifications")
                .with_description(
                    "ZK-STARK verifications by kind and result (valid, invalid, error)",
                )
                .build(),
            zk_verification_duration_seconds: meter
                .f64_histogram("qtreexo.zk.verification.duration")
                .with_unit("s")
                .with_description("ZK-STARK verification latency by kind")
                .with_boundaries(FAST_OP_BUCKETS_SECS.to_vec())
                .build(),
            zk_gate_wait_seconds: meter
                .f64_histogram("qtreexo.zk.gate.wait")
                .with_unit("s")
                .with_description("Time spent queued behind the single-flight proving gate")
                .with_boundaries(GATE_WAIT_BUCKETS_SECS.to_vec())
                .build(),
            zk_gate_waiters: meter
                .i64_up_down_counter("qtreexo.zk.gate.waiters")
                .with_description("Requests currently queued behind the single-flight proving gate")
                .build(),
            zk_prover_inflight: meter
                .i64_up_down_counter("qtreexo.zk.prover.inflight")
                .with_description("Plonky3 proofs currently executing on the blocking pool")
                .build(),
            zk_last_proven_height: meter
                .u64_gauge("qtreexo.zk.last_proven_height")
                .with_description(
                    "Highest L2 height covered by a generated ZK-STARK proof, by kind",
                )
                .build(),
            zk_worker_lagged_total: meter
                .u64_counter("qtreexo.zk.worker.lagged")
                .with_description("Times the ZK prover worker lagged behind node events")
                .build(),
            zk_trace_rows: meter
                .u64_histogram("qtreexo.zk.trace.rows")
                .with_description("STARK execution trace height (rows) by kind")
                .with_boundaries(TRACE_ROWS_BUCKETS.to_vec())
                .build(),
            zk_accumulator_live_utxos: meter
                .u64_gauge("qtreexo.zk.accumulator.live.utxos")
                .with_description("Live (unspent) UTXOs tracked by the Poseidon2 accumulator")
                .build(),
            zk_accumulator_apply_duration_seconds: meter
                .f64_histogram("qtreexo.zk.accumulator.apply.duration")
                .with_unit("s")
                .with_description("Per-block Poseidon2UtxoTree apply latency")
                .with_boundaries(FAST_OP_BUCKETS_SECS.to_vec())
                .build(),
            zk_checkpoint_bytes: meter
                .u64_gauge("qtreexo.zk.checkpoint.bytes")
                .with_description("Compressed size of the latest Poseidon2UtxoTree checkpoint")
                .build(),
            l1_anchors_total: meter
                .u64_counter("qtreexo.l1.anchors")
                .with_description("Bitcoin L1 anchor commitments built by format and result")
                .build(),
            l1_anchor_signatures_total: meter
                .u64_counter("qtreexo.l1.anchor.signatures")
                .with_description(
                    "Anchor signature requests by signer and result (ok|refused|invalid|unreachable|timeout, R8b)",
                )
                .build(),
            l1_anchor_signers_valid: meter
                .u64_gauge("qtreexo.l1.anchor.signers.valid")
                .with_description("Valid signatures gathered in the last anchor signing round")
                .build(),
            l1_anchor_signers_below_threshold: meter
                .u64_gauge("qtreexo.l1.anchor.signers.below_threshold")
                .with_description(
                    "1 when the last anchor signing round gathered fewer signatures than the policy threshold",
                )
                .build(),
            signer_requests_total: meter
                .u64_counter("qtreexo.signer.requests")
                .with_description("anchor-signer requests by result (signed|refused|unauthorized) and refusal reason")
                .build(),
            p2p_secure_handshakes_total: meter
                .u64_counter("qtreexo.p2p.secure.handshakes")
                .with_description("P2P TLS handshakes by transport (tcp|relay), key exchange group and result (ok|rejected|failed)")
                .build(),
            actor_command_duration_seconds: meter
                .f64_histogram("qtreexo.actor.command.duration")
                .with_unit("s")
                .with_description("Time each command occupies the single NodeActor thread")
                .with_boundaries(FAST_OP_BUCKETS_SECS.to_vec())
                .build(),
            zk_last_proven_block: Arc::new(AtomicU64::new(0)),
            zk_last_proven_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn from_global() -> Self {
        let meter = global::meter("qtreexo");
        Self::from_meter(&meter)
    }

    pub fn set_chain_gauges(
        &self,
        mode: &str,
        height: u64,
        utxos: u64,
        mempool_len: u64,
        l1_h: u64,
    ) {
        let attrs = [KeyValue::new("mode", mode.to_string())];
        self.chain_height.record(height, &attrs);
        self.utxo_count.record(utxos, &attrs);
        self.mempool_txs.record(mempool_len, &attrs);
        self.l1_anchor_height.record(l1_h, &[]);
    }

    pub fn set_mempool_size(&self, mode: &str, mempool_len: u64) {
        self.mempool_txs
            .record(mempool_len, &[KeyValue::new("mode", mode.to_string())]);
    }

    pub fn set_l1_anchor_height(&self, l1_height: u64) {
        self.l1_anchor_height.record(l1_height, &[]);
    }

    pub fn record_block_commit(&self, mode: &str, source: &str, secs: f64) {
        self.block_commit_duration_seconds.record(
            secs,
            &[
                KeyValue::new("mode", mode.to_string()),
                KeyValue::new("source", source.to_string()),
            ],
        );
    }

    pub fn record_tx_submitted(&self, transport: &str, sealed: bool, result: &str) {
        self.tx_submitted_total.add(
            1,
            &[
                KeyValue::new("transport", transport.to_string()),
                KeyValue::new("sealed", sealed),
                KeyValue::new("result", result.to_string()),
            ],
        );
    }

    pub fn record_bft_round_change(&self, reason: &str) {
        self.bft_round_changes_total
            .add(1, &[KeyValue::new("reason", reason.to_string())]);
    }

    pub fn record_bft_commit(&self) {
        self.bft_blocks_committed_total.add(1, &[]);
    }

    pub fn record_compact_miss(&self, missing_txs: u64) {
        self.p2p_compact_block_misses_total.add(missing_txs, &[]);
    }

    pub fn record_pegout(&self, forced_exit: bool) {
        self.l1_pegouts_committed_total
            .add(1, &[KeyValue::new("forced_exit", forced_exit)]);
    }

    pub fn record_pegin_expired_vault(&self) {
        self.l1_pegin_rejected_vault_total.add(1, &[]);
    }

    pub fn record_anchor_conflict(&self) {
        self.l1_anchor_conflicts_total.add(1, &[]);
    }

    pub fn record_anchor_recovery(&self) {
        self.l1_anchor_recoveries_total.add(1, &[]);
    }

    pub fn set_anchor_ahead_of_tip(&self, count: u64) {
        self.l1_anchor_ahead_of_tip.record(count, &[]);
    }

    pub fn set_anchor_index(&self, anchored: u64, gap_blocks: u64) {
        self.l1_anchors_indexed.record(anchored, &[]);
        self.l1_anchor_gap_blocks.record(gap_blocks, &[]);
    }

    pub fn record_api_request(&self, protocol: &str, route: &str, status: &str, secs: f64) {
        let req_attrs = [
            KeyValue::new("protocol", protocol.to_string()),
            KeyValue::new("route", route.to_string()),
            KeyValue::new("status", status.to_string()),
        ];
        self.api_requests_total.add(1, &req_attrs);
        let dur_attrs = [
            KeyValue::new("protocol", protocol.to_string()),
            KeyValue::new("route", route.to_string()),
        ];
        self.api_request_duration_seconds.record(secs, &dur_attrs);
    }

    pub fn record_api_rejected(&self, protocol: &str, reason: &str) {
        self.api_rejected_total.add(
            1,
            &[
                KeyValue::new("protocol", protocol.to_string()),
                KeyValue::new("reason", reason.to_string()),
            ],
        );
    }

    pub fn set_p2p_peers(&self, count: u64) {
        self.p2p_peers_connected.record(count, &[]);
    }

    pub fn set_p2p_kad_routing_table_peers(&self, count: u64) {
        self.p2p_kad_routing_table_peers.record(count, &[]);
    }

    pub fn set_p2p_transport_connections(&self, tcp: u64, quic: u64) {
        self.p2p_connections_active
            .record(tcp, &[KeyValue::new("transport", "tcp")]);
        self.p2p_connections_active
            .record(quic, &[KeyValue::new("transport", "quic")]);
    }

    pub fn record_p2p_message(&self, direction: &str, protocol: &str, kind: &str) {
        self.p2p_messages_total.add(
            1,
            &[
                KeyValue::new("direction", direction.to_string()),
                KeyValue::new("protocol", protocol.to_string()),
                KeyValue::new("kind", kind.to_string()),
            ],
        );
    }

    pub fn record_p2p_wire_bytes(
        &self,
        direction: &str,
        protocol: &str,
        compressed_bytes: u64,
        raw_bytes: u64,
    ) {
        self.p2p_wire_bytes_total.add(
            compressed_bytes,
            &[
                KeyValue::new("direction", direction.to_string()),
                KeyValue::new("protocol", protocol.to_string()),
                KeyValue::new("encoding", "compressed".to_string()),
            ],
        );
        self.p2p_wire_bytes_total.add(
            raw_bytes,
            &[
                KeyValue::new("direction", direction.to_string()),
                KeyValue::new("protocol", protocol.to_string()),
                KeyValue::new("encoding", "raw".to_string()),
            ],
        );
    }

    pub fn record_p2p_sync_rtt(&self, kind: &str, secs: f64) {
        self.p2p_sync_rtt_seconds
            .record(secs, &[KeyValue::new("kind", kind.to_string())]);
    }

    pub fn record_zk_prove(&self, secs: f64, bytes: u64) {
        self.zk_prove_duration_seconds.record(secs, &[]);
        self.zk_proof_bytes.record(bytes, &[]);
    }

    pub fn record_zk_verify(&self, secs: f64) {
        self.zk_verify_duration_seconds.record(secs, &[]);
    }

    pub fn record_zk_epoch_prove(&self, secs: f64, bytes: u64) {
        self.zk_epoch_prove_duration_seconds.record(secs, &[]);
        self.zk_epoch_proof_bytes.record(bytes, &[]);
    }

    pub fn set_zk_accumulator_leaves(&self, leaves: u64) {
        self.zk_accumulator_leaves.record(leaves, &[]);
    }

    pub fn record_zk_proof(&self, kind: ZkKind, result: ZkResult, reason: Option<ZkReason>) {
        let mut attrs = vec![
            KeyValue::new("kind", kind.as_str()),
            KeyValue::new("result", result.as_str()),
        ];
        if let Some(r) = reason {
            attrs.push(KeyValue::new("reason", r.as_str()));
        }
        self.zk_proofs_total.add(1, &attrs);
    }

    pub fn record_zk_verification(
        &self,
        kind: ZkKind,
        result: ZkResult,
        reason: Option<ZkReason>,
        secs: f64,
    ) {
        let mut attrs = vec![
            KeyValue::new("kind", kind.as_str()),
            KeyValue::new("result", result.as_str()),
        ];
        if let Some(r) = reason {
            attrs.push(KeyValue::new("reason", r.as_str()));
        }
        self.zk_verifications_total.add(1, &attrs);
        self.zk_verification_duration_seconds
            .record(secs, &[KeyValue::new("kind", kind.as_str())]);
    }

    pub fn record_zk_gate_wait(&self, kind: ZkKind, secs: f64) {
        self.zk_gate_wait_seconds
            .record(secs, &[KeyValue::new("kind", kind.as_str())]);
    }

    pub fn add_zk_gate_waiters(&self, delta: i64) {
        self.zk_gate_waiters.add(delta, &[]);
    }

    pub fn add_zk_prover_inflight(&self, kind: ZkKind, delta: i64) {
        self.zk_prover_inflight
            .add(delta, &[KeyValue::new("kind", kind.as_str())]);
    }

    fn last_proven_slot(&self, kind: ZkKind) -> Option<&Arc<AtomicU64>> {
        match kind {
            ZkKind::Block => Some(&self.zk_last_proven_block),
            ZkKind::Epoch => Some(&self.zk_last_proven_epoch),
            ZkKind::PreAnchor => None,
        }
    }

    /// Records the highest L2 height covered by a proof of `kind` (monotonic until a rollback clamps it).
    pub fn set_zk_last_proven_height(&self, kind: ZkKind, height: u64) {
        let Some(slot) = self.last_proven_slot(kind) else {
            return;
        };
        let prev = slot.fetch_max(height, Ordering::Relaxed);
        self.zk_last_proven_height
            .record(prev.max(height), &[KeyValue::new("kind", kind.as_str())]);
    }

    /// Lowers the last-proven heights after a reorg so `chain_height - last_proven_height` never goes negative.
    pub fn clamp_zk_last_proven_height(&self, max_height: u64) {
        for kind in [ZkKind::Block, ZkKind::Epoch] {
            let Some(slot) = self.last_proven_slot(kind) else {
                continue;
            };
            let prev = slot.fetch_min(max_height, Ordering::Relaxed);
            if prev > max_height {
                self.zk_last_proven_height
                    .record(max_height, &[KeyValue::new("kind", kind.as_str())]);
            }
        }
    }

    pub fn record_zk_worker_lagged(&self) {
        self.zk_worker_lagged_total.add(1, &[]);
    }

    pub fn record_zk_trace_rows(&self, kind: ZkKind, rows: u64) {
        self.zk_trace_rows
            .record(rows, &[KeyValue::new("kind", kind.as_str())]);
    }

    pub fn set_zk_accumulator_live_utxos(&self, live: u64) {
        self.zk_accumulator_live_utxos.record(live, &[]);
    }

    pub fn record_zk_accumulator_apply(&self, secs: f64) {
        self.zk_accumulator_apply_duration_seconds.record(secs, &[]);
    }

    pub fn set_zk_checkpoint_bytes(&self, bytes: u64) {
        self.zk_checkpoint_bytes.record(bytes, &[]);
    }

    pub fn record_l1_anchor(&self, format: AnchorFormat, ok: bool) {
        self.l1_anchors_total.add(
            1,
            &[
                KeyValue::new("format", format.as_str()),
                KeyValue::new("result", if ok { "ok" } else { "error" }),
            ],
        );
    }

    pub fn record_anchor_signature(&self, signer: &str, result: &'static str) {
        self.l1_anchor_signatures_total.add(
            1,
            &[
                KeyValue::new("signer", signer.to_string()),
                KeyValue::new("result", result),
            ],
        );
    }

    pub fn set_anchor_signers(&self, valid: u64, threshold: u64) {
        self.l1_anchor_signers_valid.record(valid, &[]);
        self.l1_anchor_signers_below_threshold
            .record(u64::from(valid < threshold), &[]);
    }

    pub fn record_signer_request(&self, result: &'static str, reason: &'static str) {
        self.signer_requests_total.add(
            1,
            &[
                KeyValue::new("result", result),
                KeyValue::new("reason", reason),
            ],
        );
    }

    pub fn record_p2p_secure_handshake(
        &self,
        transport: &'static str,
        group: &'static str,
        result: &'static str,
    ) {
        self.p2p_secure_handshakes_total.add(
            1,
            &[
                KeyValue::new("transport", transport),
                KeyValue::new("group", group),
                KeyValue::new("result", result),
            ],
        );
    }

    pub fn record_actor_command(&self, command: &'static str, secs: f64) {
        self.actor_command_duration_seconds
            .record(secs, &[KeyValue::new("command", command)]);
    }
}

pub struct TelemetryGuard {
    pub metrics: Arc<QtreexoMetrics>,
    pub prometheus_registry: Option<Registry>,
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: SdkMeterProvider,
    logger_provider: Option<SdkLoggerProvider>,
}

impl TelemetryGuard {
    /// Flushes and shuts down OpenTelemetry exporters cleanly during graceful shutdown.
    pub fn shutdown(self) {
        if let Some(ref tp) = self.tracer_provider {
            let _ = tp.force_flush();
            let _ = tp.shutdown();
        }
        let _ = self.meter_provider.force_flush();
        let _ = self.meter_provider.shutdown();
        if let Some(ref lp) = self.logger_provider {
            let _ = lp.force_flush();
            let _ = lp.shutdown();
        }
    }
}

pub fn init_telemetry(cfg: TelemetryConfig) -> Result<TelemetryGuard, TelemetryError> {
    global::set_text_map_propagator(TraceContextPropagator::new());

    let resource = Resource::builder()
        .with_service_name(cfg.service_name.clone())
        .with_attributes([
            KeyValue::new("qtreexo.node.mode", cfg.node_mode.clone()),
            KeyValue::new("qtreexo.chain.id", i64::from(cfg.chain_id)),
        ])
        .build();

    let mut meter_builder = SdkMeterProvider::builder().with_resource(resource.clone());
    let prometheus_registry = if cfg.enable_prometheus {
        let registry = Registry::new();
        let prom_exporter = opentelemetry_prometheus::exporter()
            .with_registry(registry.clone())
            .build()
            .map_err(|e| TelemetryError::Exporter(e.to_string()))?;
        meter_builder = meter_builder.with_reader(prom_exporter);
        Some(registry)
    } else {
        None
    };

    if let Some(ref endpoint) = cfg.otlp_endpoint {
        let otlp_metrics = MetricExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint.clone())
            .with_compression(Compression::Zstd)
            .build()
            .map_err(|e| TelemetryError::Exporter(e.to_string()))?;
        meter_builder = meter_builder.with_periodic_exporter(otlp_metrics);
    }

    let meter_provider = meter_builder.build();
    global::set_meter_provider(meter_provider.clone());
    let metrics = Arc::new(QtreexoMetrics::from_global());

    let (tracer_provider, otel_trace_layer, logger_provider, otel_log_layer) =
        if let Some(ref endpoint) = cfg.otlp_endpoint {
            let span_exporter = SpanExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint.clone())
                .with_compression(Compression::Zstd)
                .build()
                .map_err(|e| TelemetryError::Exporter(e.to_string()))?;
            let tp = SdkTracerProvider::builder()
                .with_resource(resource.clone())
                .with_batch_exporter(span_exporter)
                .build();
            global::set_tracer_provider(tp.clone());
            let tracer = tp.tracer(cfg.service_name.clone());
            let trace_layer = tracing_opentelemetry::layer().with_tracer(tracer);

            let log_exporter = LogExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint.clone())
                .with_compression(Compression::Zstd)
                .build()
                .map_err(|e| TelemetryError::Exporter(e.to_string()))?;
            let lp = SdkLoggerProvider::builder()
                .with_resource(resource)
                .with_batch_exporter(log_exporter)
                .build();
            let log_layer = OpenTelemetryTracingBridge::new(&lp);

            (Some(tp), Some(trace_layer), Some(lp), Some(log_layer))
        } else {
            (None, None, None, None)
        };

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.log_filter));
    let fmt_layer = match cfg.log_format {
        LogFormat::Pretty => tracing_subscriber::fmt::layer().boxed(),
        LogFormat::Json => tracing_subscriber::fmt::layer().json().boxed(),
    };

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt_layer)
        .with(otel_trace_layer)
        .with(otel_log_layer)
        .try_init()
        .map_err(|e| TelemetryError::SubscriberInit(e.to_string()))?;

    Ok(TelemetryGuard {
        metrics,
        prometheus_registry,
        tracer_provider,
        meter_provider,
        logger_provider,
    })
}

pub fn render_prometheus_metrics(registry: &Registry) -> Result<String, String> {
    let encoder = TextEncoder::new();
    let families = registry.gather();
    encoder
        .encode_to_string(&families)
        .map_err(|e| format!("failed to encode prometheus metrics: {e}"))
}

pub fn prometheus_http_response(registry: &Registry) -> Response {
    match render_prometheus_metrics(registry) {
        Ok(body) => {
            let mut resp = (StatusCode::OK, body).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
    }
}

pub struct MetricsServerHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MetricsServerHandle {
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn get_dedicated_metrics(State(registry): State<Registry>) -> Response {
    prometheus_http_response(&registry)
}

/// Spawns a dedicated internal HTTP endpoint exposing `GET /metrics` for Prometheus scraping.
pub async fn spawn_metrics_server(
    addr: SocketAddr,
    registry: Registry,
) -> Result<MetricsServerHandle, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let router = Router::new()
        .route("/metrics", get(get_dedicated_metrics))
        .with_state(registry);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(MetricsServerHandle {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
    })
}

struct HttpHeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HttpHeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

struct GrpcMetadataExtractor<'a>(&'a MetadataMap);

impl Extractor for GrpcMetadataExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0
            .keys()
            .filter_map(|k| match k {
                KeyRef::Ascii(name) => Some(name.as_str()),
                KeyRef::Binary(_) => None,
            })
            .collect()
    }
}

/// Extracts W3C `traceparent` / `tracestate` context from incoming HTTP headers.
pub fn extract_http_context(headers: &HeaderMap) -> Context {
    global::get_text_map_propagator(|prop| prop.extract(&HttpHeaderExtractor(headers)))
}

/// Compact 25-byte fixed binary representation of W3C Trace Context propagated opt-in over P2P TCP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub trace_flags: u8,
}

impl WireTraceContext {
    /// Captures the active W3C trace context from the current `tracing::Span`, if valid.
    pub fn from_current_span() -> Option<Self> {
        let ctx = tracing::Span::current().context();
        let span = ctx.span();
        let sc = span.span_context();
        if !sc.is_valid() {
            return None;
        }
        Some(Self {
            trace_id: sc.trace_id().to_bytes(),
            span_id: sc.span_id().to_bytes(),
            trace_flags: sc.trace_flags().to_u8(),
        })
    }

    /// Reconstructs a remote OpenTelemetry `Context` to attach as parent of an incoming P2P span.
    pub fn to_remote_context(self) -> Option<Context> {
        self.to_span_context()
            .map(|sc| Context::new().with_remote_span_context(sc))
    }

    /// Rebuilds the remote `SpanContext`, usable as a parent or as a span *link*.
    pub fn to_span_context(self) -> Option<SpanContext> {
        let sc = SpanContext::new(
            TraceId::from_bytes(self.trace_id),
            SpanId::from_bytes(self.span_id),
            TraceFlags::new(self.trace_flags),
            true,
            TraceState::NONE,
        );
        if !sc.is_valid() {
            return None;
        }
        Some(sc)
    }
}

/// Extracts W3C `traceparent` / `tracestate` context from incoming gRPC metadata.
pub fn extract_grpc_context(metadata: &MetadataMap) -> Context {
    global::get_text_map_propagator(|prop| prop.extract(&GrpcMetadataExtractor(metadata)))
}
