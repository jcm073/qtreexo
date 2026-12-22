use crate::adapters::api_guard::{ApiGuard, GuardRejection};
use crate::adapters::mempool::MempoolError;
use crate::adapters::node_actor::{
    AnchorAheadInfo, AnchoringStatus, NodeError, NodeEvent, NodeHandle, NodeMode,
};
use crate::adapters::observability::{QtreexoMetrics, extract_grpc_context};
use crate::domain::crypto::{Hash256, PqKem, PqKemPublicKey, PqKemSecretKey, PqSealedEnvelope};
use crate::domain::l1::{L1AnchorRecord, PegOutReceipt};
use crate::domain::model::{BlockPackage, Transaction};
use crate::ports::settlement::SettlementError;
use crate::ports::zk_prover::{ZkBlockProof, ZkEpochProof, ZkProverError};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::codec::CompressionEncoding;
use tonic::metadata::MetadataMap;
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::{Request, Response, Status, Streaming};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

#[allow(clippy::all)]
pub mod proto {
    tonic::include_proto!("qtreexo.v1");
}

/// Encoded protobuf `FileDescriptorSet` emitted purely in Rust by `protox` in `build.rs`.
pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("qtreexo_descriptor");

/// Associated data bound into `SubmitSealedTransaction` ML-KEM-768 envelopes (isolated from REST/P2P).
pub const GRPC_SEALED_TX_AAD: &[u8] = b"blockchain/grpc/tx_sealed/v1";

/// Maximum inbound protobuf message size accepted by the gRPC server (4 MiB, aligned with P2P limit).
pub const MAX_GRPC_DECODING_BYTES: usize = 4 * 1024 * 1024;

/// Maximum outbound protobuf message size encoded by the gRPC server (32 MiB for full Utreexo block packages).
pub const MAX_GRPC_ENCODING_BYTES: usize = 32 * 1024 * 1024;

const STREAM_CHANNEL_CAPACITY: usize = 64;
const MAX_STREAM_SUBMIT_TXS: usize = 4096;

use proto::qtreexo_node_server::{QtreexoNode, QtreexoNodeServer};
use proto::{
    AnchorAheadMsg, AnchoringAmendmentMsg, AnchoringStatusMsg, AppliedRecoveryMsg, BlockEvent,
    GetAnchoringRequest, GetBalanceRequest, GetBalanceResponse, GetBlockRequest, GetBlockResponse,
    GetBlockZkProofRequest, GetBlockZkProofResponse, GetEpochZkProofRequest,
    GetEpochZkProofResponse, GetKemPublicKeyRequest, GetKemPublicKeyResponse, GetMempoolRequest,
    GetMempoolResponse, GetPegOutProofRequest, GetPegOutProofResponse, GetStatusRequest,
    GetStatusResponse, L1AnchorRecordMsg, ListL1AnchorsRequest, ListL1AnchorsResponse,
    ListPegOutsRequest, ListPegOutsResponse, PegOutReceiptMsg, PublishL1AnchorRequest,
    SignerPolicyMsg, SubmitSealedTransactionRequest, SubmitTransactionRequest,
    SubmitTransactionResponse, SubmitTransactionStreamResponse, SubmitTxItemResult,
    SubscribeBlocksRequest, SubscribePegOutsRequest, SubscribeTransactionsRequest,
    TransactionEvent, UtxoItem, VerifyBlockZkProofRequest, VerifyBlockZkProofResponse,
    VerifyEpochZkProofRequest, VerifyEpochZkProofResponse,
};

#[derive(Clone)]
pub struct GrpcState {
    pub handle: NodeHandle,
    pub kem_keypair: Option<Arc<(PqKemSecretKey, PqKemPublicKey)>>,
    pub api_guard: Option<Arc<ApiGuard>>,
    pub metrics: Arc<QtreexoMetrics>,
}

impl GrpcState {
    pub fn new(
        handle: NodeHandle,
        kem_keypair: Option<Arc<(PqKemSecretKey, PqKemPublicKey)>>,
    ) -> Self {
        Self {
            handle,
            kem_keypair,
            api_guard: None,
            metrics: Arc::new(QtreexoMetrics::from_global()),
        }
    }
}

#[derive(Clone)]
struct GrpcAuthRateLimitInterceptor {
    api_guard: Option<Arc<ApiGuard>>,
    metrics: Arc<QtreexoMetrics>,
}

impl Interceptor for GrpcAuthRateLimitInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let Some(ref guard) = self.api_guard else {
            return Ok(request);
        };
        let client_ip = request
            .remote_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let auth_header = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        match guard.check_request(client_ip, auth_header, true) {
            Ok(()) => Ok(request),
            Err(GuardRejection::Unauthorized) => {
                self.metrics.record_api_rejected("grpc", "unauthorized");
                Err(Status::unauthenticated("missing or invalid bearer token"))
            }
            Err(GuardRejection::RateLimited) => {
                self.metrics.record_api_rejected("grpc", "rate_limited");
                Err(Status::resource_exhausted("rate limit exceeded"))
            }
        }
    }
}

pub struct GrpcServerHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl GrpcServerHandle {
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub struct QtreexoGrpcService {
    state: GrpcState,
}

impl QtreexoGrpcService {
    pub fn new(state: GrpcState) -> Self {
        Self { state }
    }

    async fn run_unary<F, T>(
        &self,
        method: &'static str,
        metadata: &MetadataMap,
        fut: F,
    ) -> Result<Response<T>, Status>
    where
        F: Future<Output = Result<Response<T>, Status>>,
    {
        let start = Instant::now();
        let parent_cx = extract_grpc_context(metadata);
        let span = tracing::info_span!(
            "grpc.request",
            rpc.system = "grpc",
            rpc.service = "qtreexo.v1.QtreexoNode",
            rpc.method = method,
            rpc.grpc.status_code = tracing::field::Empty
        );
        let _ = span.set_parent(parent_cx);
        let res = fut.instrument(span.clone()).await;
        let code_label = match &res {
            Ok(_) => "OK".to_string(),
            Err(s) => format!("{:?}", s.code()),
        };
        span.record("rpc.grpc.status_code", &code_label);
        self.state.metrics.record_api_request(
            "grpc",
            method,
            &code_label,
            start.elapsed().as_secs_f64(),
        );
        res
    }
}

fn map_node_error(err: NodeError) -> Status {
    match &err {
        NodeError::Mempool(MempoolError::AlreadyInMempool) => {
            Status::already_exists(err.to_string())
        }
        NodeError::Mempool(MempoolError::Full { .. }) => {
            Status::resource_exhausted(err.to_string())
        }
        NodeError::Mempool(_)
        | NodeError::Domain(_)
        | NodeError::InvalidPegOut(_)
        | NodeError::ZeroAmount
        | NodeError::InsufficientBalance { .. } => Status::invalid_argument(err.to_string()),
        NodeError::BridgeModeRequired
        | NodeError::GenesisMismatch(_)
        | NodeError::AnchoredForkRewound { .. }
        | NodeError::PegOutProofPending { .. }
        | NodeError::PegOutProofConflict { .. } => Status::failed_precondition(err.to_string()),
        NodeError::Settlement(
            SettlementError::InvalidOriginOutput(_) | SettlementError::OriginNotFound(_),
        ) => Status::invalid_argument(err.to_string()),
        NodeError::Settlement(_) | NodeError::ActorClosed => Status::unavailable(err.to_string()),
        NodeError::ZkProver(ZkProverError::NotConfigured(_)) => {
            Status::failed_precondition(err.to_string())
        }
        NodeError::ZkProver(ZkProverError::BlockNotFound(_)) => Status::not_found(err.to_string()),
        NodeError::ZkProver(
            ZkProverError::InvalidWitness(_)
            | ZkProverError::Verification(_)
            | ZkProverError::Serialization(_)
            | ZkProverError::Compression(_),
        ) => Status::invalid_argument(err.to_string()),
        NodeError::ZkProver(ZkProverError::Proving(_)) => Status::internal(err.to_string()),
        NodeError::Repository(_) | NodeError::ProofService(_) | NodeError::ThreadSpawn(_) => {
            Status::internal(err.to_string())
        }
    }
}

fn parse_hash32(bytes: &[u8], label: &str) -> Result<Hash256, Status> {
    bytes
        .try_into()
        .map_err(|_| Status::invalid_argument(format!("{label} must be exactly 32 bytes")))
}

fn decode_hex_bytes(hex_str: &str, label: &str) -> Result<Vec<u8>, Status> {
    hex::decode(hex_str)
        .map_err(|e| Status::internal(format!("invalid internal hex for {label}: {e}")))
}

struct BlockProtoData {
    block_hash: Vec<u8>,
    height: u64,
    prev_block_hash: Vec<u8>,
    merkle_root: Vec<u8>,
    utreexo_root_hash: Vec<u8>,
    bitcoin_anchor_txid: Vec<u8>,
    l1_anchor_height: u64,
    timestamp: u64,
    tx_count: u32,
    vote_count: u32,
    block_bytes: Vec<u8>,
    block_package_bytes: Vec<u8>,
}

impl BlockProtoData {
    fn from_package(pkg: &BlockPackage, include_utreexo_proof: bool) -> Result<Self, Status> {
        let block_bytes = postcard::to_allocvec(&pkg.block)
            .map_err(|e| Status::internal(format!("failed to encode block: {e}")))?;
        let block_package_bytes = if include_utreexo_proof {
            postcard::to_allocvec(pkg)
                .map_err(|e| Status::internal(format!("failed to encode block package: {e}")))?
        } else {
            Vec::new()
        };

        let header = &pkg.block.header;
        Ok(Self {
            block_hash: pkg.block.hash().to_vec(),
            height: header.height,
            prev_block_hash: header.prev_block_hash.to_vec(),
            merkle_root: header.merkle_root.to_vec(),
            utreexo_root_hash: header.utreexo_root_hash.to_vec(),
            bitcoin_anchor_txid: header.bitcoin_anchor_txid.to_vec(),
            l1_anchor_height: header.l1_anchor_height,
            timestamp: header.timestamp,
            tx_count: pkg.block.transactions.len() as u32,
            vote_count: pkg.block.committee_votes.len() as u32,
            block_bytes,
            block_package_bytes,
        })
    }
}

impl From<BlockProtoData> for GetBlockResponse {
    fn from(d: BlockProtoData) -> Self {
        Self {
            block_hash: d.block_hash,
            height: d.height,
            prev_block_hash: d.prev_block_hash,
            merkle_root: d.merkle_root,
            utreexo_root_hash: d.utreexo_root_hash,
            bitcoin_anchor_txid: d.bitcoin_anchor_txid,
            l1_anchor_height: d.l1_anchor_height,
            timestamp: d.timestamp,
            tx_count: d.tx_count,
            vote_count: d.vote_count,
            block_bytes: d.block_bytes,
            block_package_bytes: d.block_package_bytes,
        }
    }
}

impl From<BlockProtoData> for BlockEvent {
    fn from(d: BlockProtoData) -> Self {
        Self {
            block_hash: d.block_hash,
            height: d.height,
            prev_block_hash: d.prev_block_hash,
            merkle_root: d.merkle_root,
            utreexo_root_hash: d.utreexo_root_hash,
            bitcoin_anchor_txid: d.bitcoin_anchor_txid,
            l1_anchor_height: d.l1_anchor_height,
            timestamp: d.timestamp,
            tx_count: d.tx_count,
            vote_count: d.vote_count,
            block_bytes: d.block_bytes,
            block_package_bytes: d.block_package_bytes,
        }
    }
}

fn pegout_receipt_to_proto(r: &PegOutReceipt) -> PegOutReceiptMsg {
    PegOutReceiptMsg {
        l2_txid: r.l2_txid.to_vec(),
        l2_vout: r.l2_vout,
        l2_block_height: r.l2_block_height,
        l2_block_hash: r.l2_block_hash.to_vec(),
        amount_sats: r.amount_sats,
        l1_script_pubkey: r.l1_script_pubkey.clone(),
        forced_exit: r.forced_exit,
        receipt_hash: r.receipt_hash().to_vec(),
    }
}

fn anchor_ahead_to_proto(a: AnchorAheadInfo) -> AnchorAheadMsg {
    AnchorAheadMsg {
        l2_height: a.l2_height,
        l1_height: a.l1_height,
        l1_txid: a.l1_txid,
    }
}

/// `GET /anchoring` as a protobuf message (same fields, same encodings).
pub fn anchoring_status_to_proto(s: AnchoringStatus) -> AnchoringStatusMsg {
    AnchoringStatusMsg {
        enforced: s.enforced,
        anchor_keys: s.anchor_keys,
        signers: s
            .signers
            .into_iter()
            .map(|p| SignerPolicyMsg {
                output_key: p.output_key,
                threshold: u32::from(p.threshold),
                keys: p.keys,
            })
            .collect(),
        recovery_key: s.recovery_key,
        max_revoke_l1_blocks: s.max_revoke_l1_blocks,
        amendments: s
            .amendments
            .into_iter()
            .map(|a| AnchoringAmendmentMsg {
                hash: a.hash,
                from_l1_height: a.from_l1_height,
                revoke_from_l1: a.revoke_from_l1,
                anchor_keys: a.anchor_keys,
                recovery_key: a.recovery_key,
                reason: a.reason,
            })
            .collect(),
        recoveries: s
            .recoveries
            .into_iter()
            .map(|r| AppliedRecoveryMsg {
                l1_height: r.l1_height,
                l1_txid: r.l1_txid,
                new_anchor_keys: r.new_anchor_keys,
                next_recovery_key: r.next_recovery_key,
                revoke_from_l1: r.revoke_from_l1,
            })
            .collect(),
        quarantined: s
            .quarantined
            .into_iter()
            .map(anchor_ahead_to_proto)
            .collect(),
        anchor_ahead_of_tip: s.anchor_ahead_of_tip.map(anchor_ahead_to_proto),
    }
}

fn l1_anchor_to_proto(rec: &L1AnchorRecord) -> L1AnchorRecordMsg {
    let (
        has_zk_anchor,
        zk_epoch_start_height,
        prev_zk_utxo_root,
        new_zk_utxo_root,
        new_next_leaf_index,
        zk_proof_hash,
    ) = match &rec.commitment.zk_anchor {
        Some(zk) => (
            true,
            zk.epoch_start_height,
            zk.prev_zk_utxo_root.to_vec(),
            zk.new_zk_utxo_root.to_vec(),
            zk.new_next_leaf_index,
            zk.zk_proof_hash.to_vec(),
        ),
        None => (false, 0, Vec::new(), Vec::new(), 0, Vec::new()),
    };
    L1AnchorRecordMsg {
        chain_id: rec.commitment.chain_id,
        l2_height: rec.commitment.l2_height,
        l2_block_hash: rec.commitment.l2_block_hash.to_vec(),
        utreexo_root_hash: rec.commitment.utreexo_root_hash.to_vec(),
        pegout_merkle_root: rec.commitment.pegout_merkle_root.to_vec(),
        commitment_hash: rec.commitment.commitment_hash().to_vec(),
        bitcoin_txid: rec.bitcoin_txid.to_vec(),
        bitcoin_txid_display: rec.bitcoin_txid_display.clone(),
        taproot_script_pubkey_hex: rec.taproot_script_pubkey_hex.clone(),
        broadcast: rec.broadcast,
        has_zk_anchor,
        zk_epoch_start_height,
        prev_zk_utxo_root,
        new_zk_utxo_root,
        new_next_leaf_index,
        zk_proof_hash,
    }
}

async fn forward_node_events<T, F, Fut>(
    mut events_rx: broadcast::Receiver<NodeEvent>,
    tx: mpsc::Sender<Result<T, Status>>,
    lag_label: &'static str,
    mut map_event: F,
) where
    F: FnMut(NodeEvent) -> Fut,
    Fut: Future<Output = Result<Vec<T>, Status>>,
{
    loop {
        tokio::select! {
            _ = tx.closed() => break,
            ev = events_rx.recv() => {
                match ev {
                    Ok(event) => {
                        match map_event(event).await {
                            Ok(items) => {
                                for item in items {
                                    if tx.send(Ok(item)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(status) => {
                                let _ = tx.send(Err(status)).await;
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        let _ = tx.send(Err(Status::data_loss(format!(
                            "{lag_label} subscriber lagged by {n} events"
                        )))).await;
                        return;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

#[tonic::async_trait]
impl QtreexoNode for QtreexoGrpcService {
    async fn get_status(
        &self,
        request: Request<GetStatusRequest>,
    ) -> Result<Response<GetStatusResponse>, Status> {
        self.run_unary("GetStatus", request.metadata(), async {
            let status = self.state.handle.status().await.map_err(map_node_error)?;
            let tip_hash = decode_hex_bytes(&status.tip_hash, "tip_hash")?;
            let mode = match status.mode {
                NodeMode::Bridge => "bridge",
                NodeMode::Validator => "validator",
            };
            Ok(Response::new(GetStatusResponse {
                mode: mode.to_string(),
                chain_id: status.chain_id,
                height: status.height,
                tip_hash,
                tip_timestamp: status.tip_timestamp,
                utxo_count: status.utxo_count,
                mempool_size: status.mempool_size as u64,
                committee_size: status.committee_size as u32,
                committee_quorum: status.committee_quorum as u32,
                l1_anchor_height: status.l1_anchor_height,
                latest_bitcoin_anchor_txid: status.latest_bitcoin_anchor_txid,
            }))
        })
        .await
    }

    async fn get_block(
        &self,
        request: Request<GetBlockRequest>,
    ) -> Result<Response<GetBlockResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("GetBlock", &metadata, async {
            let pkg = self
                .state
                .handle
                .get_block_package(req.height)
                .await
                .map_err(map_node_error)?
                .ok_or_else(|| {
                    Status::not_found(format!("block at height {} not found", req.height))
                })?;

            let data = BlockProtoData::from_package(&pkg, req.include_utreexo_proof)?;
            Ok(Response::new(data.into()))
        })
        .await
    }

    async fn get_balance(
        &self,
        request: Request<GetBalanceRequest>,
    ) -> Result<Response<GetBalanceResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("GetBalance", &metadata, async {
            let pk_hash = parse_hash32(&req.pk_hash, "pk_hash")?;
            let info = self
                .state
                .handle
                .get_balance(pk_hash)
                .await
                .map_err(map_node_error)?;

            let utxos = info
                .utxos
                .into_iter()
                .map(|u| UtxoItem {
                    txid: u.outpoint.txid.to_vec(),
                    vout: u.outpoint.vout,
                    value_sats: u.entry.value,
                    height: u.entry.height,
                    spent_in_mempool: u.spent_in_mempool,
                })
                .collect();

            Ok(Response::new(GetBalanceResponse {
                pk_hash: pk_hash.to_vec(),
                confirmed_sats: info.confirmed,
                spendable_sats: info.spendable,
                pending_incoming_sats: info.pending_incoming,
                utxos,
            }))
        })
        .await
    }

    async fn get_mempool(
        &self,
        request: Request<GetMempoolRequest>,
    ) -> Result<Response<GetMempoolResponse>, Status> {
        self.run_unary("GetMempool", request.metadata(), async {
            let summary = self
                .state
                .handle
                .get_mempool_info()
                .await
                .map_err(map_node_error)?;
            let mut txids = Vec::with_capacity(summary.txids.len());
            for hex_txid in &summary.txids {
                txids.push(decode_hex_bytes(hex_txid, "mempool txid")?);
            }

            Ok(Response::new(GetMempoolResponse {
                count: summary.count as u64,
                total_fees_sats: summary.total_fees,
                txids,
            }))
        })
        .await
    }

    async fn submit_transaction(
        &self,
        request: Request<SubmitTransactionRequest>,
    ) -> Result<Response<SubmitTransactionResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("SubmitTransaction", &metadata, async {
            let tx = match Transaction::deserialize(&req.tx_bytes) {
                Ok(tx) => tx,
                Err(e) => {
                    self.state
                        .metrics
                        .record_tx_submitted("grpc", false, "rejected");
                    return Err(Status::invalid_argument(format!(
                        "invalid tx encoding: {e}"
                    )));
                }
            };
            match self.state.handle.submit_tx(tx).await {
                Ok(txid) => {
                    self.state
                        .metrics
                        .record_tx_submitted("grpc", false, "accepted");
                    Ok(Response::new(SubmitTransactionResponse {
                        txid: txid.to_vec(),
                    }))
                }
                Err(err) => {
                    self.state
                        .metrics
                        .record_tx_submitted("grpc", false, "rejected");
                    Err(map_node_error(err))
                }
            }
        })
        .await
    }

    async fn submit_transaction_stream(
        &self,
        request: Request<Streaming<SubmitTransactionRequest>>,
    ) -> Result<Response<SubmitTransactionStreamResponse>, Status> {
        let metadata = request.metadata().clone();
        let mut stream = request.into_inner();
        self.run_unary("SubmitTransactionStream", &metadata, async move {
            let mut accepted = 0u64;
            let mut rejected = 0u64;
            let mut results = Vec::new();
            let mut index = 0u64;

            while let Some(item) = stream.next().await {
                if index as usize >= MAX_STREAM_SUBMIT_TXS {
                    return Err(Status::resource_exhausted(format!(
                        "batch stream exceeded maximum {MAX_STREAM_SUBMIT_TXS} transactions"
                    )));
                }

                let req = item?;
                match Transaction::deserialize(&req.tx_bytes) {
                    Ok(tx) => match self.state.handle.submit_tx(tx).await {
                        Ok(txid) => {
                            accepted += 1;
                            self.state
                                .metrics
                                .record_tx_submitted("grpc", false, "accepted");
                            results.push(SubmitTxItemResult {
                                index,
                                accepted: true,
                                txid: txid.to_vec(),
                                error: String::new(),
                            });
                        }
                        Err(err) => {
                            rejected += 1;
                            self.state
                                .metrics
                                .record_tx_submitted("grpc", false, "rejected");
                            results.push(SubmitTxItemResult {
                                index,
                                accepted: false,
                                txid: Vec::new(),
                                error: err.to_string(),
                            });
                        }
                    },
                    Err(err) => {
                        rejected += 1;
                        self.state
                            .metrics
                            .record_tx_submitted("grpc", false, "rejected");
                        results.push(SubmitTxItemResult {
                            index,
                            accepted: false,
                            txid: Vec::new(),
                            error: format!("invalid tx encoding: {err}"),
                        });
                    }
                }
                index += 1;
            }

            Ok(Response::new(SubmitTransactionStreamResponse {
                accepted,
                rejected,
                results,
            }))
        })
        .await
    }

    async fn get_kem_public_key(
        &self,
        request: Request<GetKemPublicKeyRequest>,
    ) -> Result<Response<GetKemPublicKeyResponse>, Status> {
        self.run_unary("GetKemPublicKey", request.metadata(), async {
            let (_, ek) = self.state.kem_keypair.as_deref().ok_or_else(|| {
                Status::unavailable("ML-KEM-768 sealed submission is not enabled on this node")
            })?;

            Ok(Response::new(GetKemPublicKeyResponse {
                algorithm: "ML-KEM-768+BLAKE3-KDF+ChaCha20Poly1305".to_string(),
                public_key: ek.0.to_vec(),
                aad: GRPC_SEALED_TX_AAD.to_vec(),
            }))
        })
        .await
    }

    async fn submit_sealed_transaction(
        &self,
        request: Request<SubmitSealedTransactionRequest>,
    ) -> Result<Response<SubmitTransactionResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("SubmitSealedTransaction", &metadata, async {
            let Some((dk, _)) = self.state.kem_keypair.as_deref() else {
                self.state
                    .metrics
                    .record_tx_submitted("grpc", true, "rejected");
                return Err(Status::unavailable(
                    "ML-KEM-768 sealed submission is not enabled on this node",
                ));
            };
            let envelope: PqSealedEnvelope = match postcard::from_bytes(&req.envelope_bytes) {
                Ok(env) => env,
                Err(e) => {
                    self.state
                        .metrics
                        .record_tx_submitted("grpc", true, "rejected");
                    return Err(Status::invalid_argument(format!(
                        "invalid envelope encoding: {e}"
                    )));
                }
            };

            let Ok(plaintext) = PqKem::open_envelope(dk, GRPC_SEALED_TX_AAD, &envelope) else {
                self.state
                    .metrics
                    .record_tx_submitted("grpc", true, "rejected");
                return Err(Status::invalid_argument(
                    "failed to decrypt or authenticate ML-KEM-768 sealed envelope",
                ));
            };

            let tx = match Transaction::deserialize(&plaintext) {
                Ok(tx) => tx,
                Err(e) => {
                    self.state
                        .metrics
                        .record_tx_submitted("grpc", true, "rejected");
                    return Err(Status::invalid_argument(format!("invalid tx payload: {e}")));
                }
            };
            match self.state.handle.submit_tx(tx).await {
                Ok(txid) => {
                    self.state
                        .metrics
                        .record_tx_submitted("grpc", true, "accepted");
                    Ok(Response::new(SubmitTransactionResponse {
                        txid: txid.to_vec(),
                    }))
                }
                Err(err) => {
                    self.state
                        .metrics
                        .record_tx_submitted("grpc", true, "rejected");
                    Err(map_node_error(err))
                }
            }
        })
        .await
    }

    async fn list_peg_outs(
        &self,
        request: Request<ListPegOutsRequest>,
    ) -> Result<Response<ListPegOutsResponse>, Status> {
        let metadata = request.metadata().clone();
        let from_height = request.into_inner().from_height;
        self.run_unary("ListPegOuts", &metadata, async {
            let receipts = self
                .state
                .handle
                .list_pegouts(from_height)
                .await
                .map_err(map_node_error)?;

            Ok(Response::new(ListPegOutsResponse {
                receipts: receipts.iter().map(pegout_receipt_to_proto).collect(),
            }))
        })
        .await
    }

    async fn get_peg_out_proof(
        &self,
        request: Request<GetPegOutProofRequest>,
    ) -> Result<Response<GetPegOutProofResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("GetPegOutProof", &metadata, async {
            let txid = parse_hash32(&req.l2_txid, "l2_txid")?;
            let proof = self
                .state
                .handle
                .get_pegout_proof(txid, req.l2_vout, req.from_epoch, req.allow_unanchored)
                .await
                .map_err(map_node_error)?
                .ok_or_else(|| {
                    Status::not_found(format!(
                        "peg-out receipt {}:{} not found",
                        hex::encode(txid),
                        req.l2_vout
                    ))
                })?;

            let proof_bytes = postcard::to_allocvec(&proof).map_err(|e| {
                Status::internal(format!("failed to encode peg-out burn proof: {e}"))
            })?;

            Ok(Response::new(GetPegOutProofResponse {
                receipt: Some(pegout_receipt_to_proto(&proof.receipt)),
                forced_exit_timelock_blocks: u32::from(proof.forced_exit_timelock_blocks),
                committee_vote_count: proof.committee_votes.len() as u32,
                proof_bytes,
                committee_epoch: proof.committee.epoch,
                epoch_chain_steps: proof.epoch_chain.len() as u32,
                anchored_height: proof
                    .anchor_target()
                    .map_err(|e| Status::internal(e.to_string()))?
                    .map(|(h, _)| h),
                anchor_l1_txid: proof
                    .anchor_link
                    .as_ref()
                    .map(|l| l.l1_txid.to_vec())
                    .unwrap_or_default(),
            }))
        })
        .await
    }

    async fn list_l1_anchors(
        &self,
        request: Request<ListL1AnchorsRequest>,
    ) -> Result<Response<ListL1AnchorsResponse>, Status> {
        self.run_unary("ListL1Anchors", request.metadata(), async {
            let anchors = self
                .state
                .handle
                .list_l1_anchors()
                .await
                .map_err(map_node_error)?;

            Ok(Response::new(ListL1AnchorsResponse {
                anchors: anchors.iter().map(l1_anchor_to_proto).collect(),
            }))
        })
        .await
    }

    async fn get_anchoring(
        &self,
        request: Request<GetAnchoringRequest>,
    ) -> Result<Response<AnchoringStatusMsg>, Status> {
        self.run_unary("GetAnchoring", request.metadata(), async {
            let status = self
                .state
                .handle
                .anchoring_status()
                .await
                .map_err(map_node_error)?;
            Ok(Response::new(anchoring_status_to_proto(status)))
        })
        .await
    }

    async fn publish_l1_anchor(
        &self,
        request: Request<PublishL1AnchorRequest>,
    ) -> Result<Response<L1AnchorRecordMsg>, Status> {
        let metadata = request.metadata().clone();
        let height = request.into_inner().height;
        self.run_unary("PublishL1Anchor", &metadata, async {
            let rec = self
                .state
                .handle
                .publish_l1_anchor(height)
                .await
                .map_err(map_node_error)?;
            Ok(Response::new(l1_anchor_to_proto(&rec)))
        })
        .await
    }

    type SubscribeBlocksStream = ReceiverStream<Result<BlockEvent, Status>>;

    async fn subscribe_blocks(
        &self,
        request: Request<SubscribeBlocksRequest>,
    ) -> Result<Response<Self::SubscribeBlocksStream>, Status> {
        let parent_cx = extract_grpc_context(request.metadata());
        let span = tracing::info_span!(
            "grpc.stream",
            rpc.system = "grpc",
            rpc.service = "qtreexo.v1.QtreexoNode",
            rpc.method = "SubscribeBlocks"
        );
        let _ = span.set_parent(parent_cx);
        self.state
            .metrics
            .record_api_request("grpc", "SubscribeBlocks", "OK", 0.0);

        let include_utreexo_proof = request.into_inner().include_utreexo_proof;
        let events_rx = self.state.handle.subscribe_events();
        let handle = self.state.handle.clone();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);

        tokio::spawn(
            forward_node_events(events_rx, tx, "block", move |event| {
                let handle = handle.clone();
                async move {
                    if let NodeEvent::BlockCommitted { height, .. } = event
                        && let Some(pkg) = handle
                            .get_block_package(height)
                            .await
                            .map_err(map_node_error)?
                    {
                        let data = BlockProtoData::from_package(&pkg, include_utreexo_proof)?;
                        return Ok(vec![data.into()]);
                    }
                    Ok(Vec::new())
                }
            })
            .instrument(span),
        );

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type SubscribeTransactionsStream = ReceiverStream<Result<TransactionEvent, Status>>;

    async fn subscribe_transactions(
        &self,
        request: Request<SubscribeTransactionsRequest>,
    ) -> Result<Response<Self::SubscribeTransactionsStream>, Status> {
        let parent_cx = extract_grpc_context(request.metadata());
        let span = tracing::info_span!(
            "grpc.stream",
            rpc.system = "grpc",
            rpc.service = "qtreexo.v1.QtreexoNode",
            rpc.method = "SubscribeTransactions"
        );
        let _ = span.set_parent(parent_cx);
        self.state
            .metrics
            .record_api_request("grpc", "SubscribeTransactions", "OK", 0.0);

        let events_rx = self.state.handle.subscribe_events();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);

        tokio::spawn(
            forward_node_events(events_rx, tx, "transaction", move |event| async move {
                if let NodeEvent::NewTransaction(tx_obj, _) = event {
                    let txid = tx_obj
                        .txid()
                        .map_err(|e| Status::internal(format!("failed to compute txid: {e}")))?;
                    let wtxid = tx_obj
                        .wtxid()
                        .map_err(|e| Status::internal(format!("failed to compute wtxid: {e}")))?;
                    let tx_bytes = tx_obj
                        .serialize()
                        .map_err(|e| Status::internal(format!("failed to encode tx: {e}")))?;
                    return Ok(vec![TransactionEvent {
                        txid: txid.to_vec(),
                        wtxid: wtxid.to_vec(),
                        tx_bytes,
                        input_count: tx_obj.body.inputs.len() as u32,
                        output_count: tx_obj.body.outputs.len() as u32,
                    }]);
                }
                Ok(Vec::new())
            })
            .instrument(span),
        );

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type SubscribePegOutsStream = ReceiverStream<Result<PegOutReceiptMsg, Status>>;

    async fn subscribe_peg_outs(
        &self,
        request: Request<SubscribePegOutsRequest>,
    ) -> Result<Response<Self::SubscribePegOutsStream>, Status> {
        let parent_cx = extract_grpc_context(request.metadata());
        let span = tracing::info_span!(
            "grpc.stream",
            rpc.system = "grpc",
            rpc.service = "qtreexo.v1.QtreexoNode",
            rpc.method = "SubscribePegOuts"
        );
        let _ = span.set_parent(parent_cx);
        self.state
            .metrics
            .record_api_request("grpc", "SubscribePegOuts", "OK", 0.0);

        let events_rx = self.state.handle.subscribe_events();
        let handle = self.state.handle.clone();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);

        tokio::spawn(
            forward_node_events(events_rx, tx, "peg-out", move |event| {
                let handle = handle.clone();
                async move {
                    if let NodeEvent::BlockCommitted { height, .. } = event {
                        let receipts = handle.list_pegouts(height).await.map_err(map_node_error)?;
                        return Ok(receipts
                            .iter()
                            .filter(|r| r.l2_block_height == height)
                            .map(pegout_receipt_to_proto)
                            .collect());
                    }
                    Ok(Vec::new())
                }
            })
            .instrument(span),
        );

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn get_block_zk_proof(
        &self,
        request: Request<GetBlockZkProofRequest>,
    ) -> Result<Response<GetBlockZkProofResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("GetBlockZkProof", &metadata, async {
            let proof = match self
                .state
                .handle
                .get_zk_proof(req.height)
                .await
                .map_err(map_node_error)?
            {
                Some(p) => p,
                None if req.generate_if_missing => self
                    .state
                    .handle
                    .prove_block_at_height(req.height)
                    .await
                    .map_err(map_node_error)?,
                None => {
                    return Err(Status::not_found(format!(
                        "zk-stark proof for block {} not found",
                        req.height
                    )));
                }
            };
            let encoded = postcard::to_allocvec(&proof)
                .map_err(|e| Status::internal(format!("zk proof encode error: {e}")))?;
            Ok(Response::new(GetBlockZkProofResponse {
                height: proof.public_inputs.height,
                version: u32::from(proof.version),
                trace_rows: proof.trace_rows,
                proving_time_ms: proof.proving_time_ms,
                total_coinbase_sats: proof.public_inputs.total_coinbase,
                total_fees_sats: proof.public_inputs.total_fees,
                total_pegin_sats: proof.public_inputs.total_pegin,
                total_pegout_sats: proof.public_inputs.total_pegout,
                block_hash: proof.public_inputs.block_hash.to_vec(),
                utreexo_root_hash: proof.public_inputs.utreexo_root_hash.to_vec(),
                proof_bytes: encoded,
            }))
        })
        .await
    }

    async fn verify_block_zk_proof(
        &self,
        request: Request<VerifyBlockZkProofRequest>,
    ) -> Result<Response<VerifyBlockZkProofResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("VerifyBlockZkProof", &metadata, async {
            let (proof, rem) = postcard::take_from_bytes::<ZkBlockProof>(&req.proof_bytes)
                .map_err(|e| {
                    Status::invalid_argument(format!("invalid ZkBlockProof bytes: {e}"))
                })?;
            if !rem.is_empty() {
                return Err(Status::invalid_argument(
                    "trailing bytes in ZkBlockProof payload",
                ));
            }
            let height = proof.public_inputs.height;
            let block_hash = proof.public_inputs.block_hash.to_vec();
            match self.state.handle.verify_zk_proof(proof).await {
                Ok(()) => Ok(Response::new(VerifyBlockZkProofResponse {
                    valid: true,
                    height,
                    block_hash,
                    error: String::new(),
                })),
                Err(e) => Ok(Response::new(VerifyBlockZkProofResponse {
                    valid: false,
                    height,
                    block_hash,
                    error: e.to_string(),
                })),
            }
        })
        .await
    }

    async fn get_epoch_zk_proof(
        &self,
        request: Request<GetEpochZkProofRequest>,
    ) -> Result<Response<GetEpochZkProofResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("GetEpochZkProof", &metadata, async {
            let proof = match self
                .state
                .handle
                .get_zk_epoch_proof(req.start_height, req.end_height)
                .await
                .map_err(map_node_error)?
            {
                Some(p) => p,
                None if req.generate_if_missing => self
                    .state
                    .handle
                    .prove_epoch(req.start_height, req.end_height)
                    .await
                    .map_err(map_node_error)?,
                None => {
                    return Err(Status::not_found(format!(
                        "zk-stark epoch proof for {}..={} not found",
                        req.start_height, req.end_height
                    )));
                }
            };
            let commitment_hash = proof
                .commitment_hash()
                .map_err(|e| Status::internal(format!("zk epoch commitment error: {e}")))?;
            let encoded = postcard::to_allocvec(&proof)
                .map_err(|e| Status::internal(format!("zk epoch proof encode error: {e}")))?;
            let pis = &proof.public_inputs;
            Ok(Response::new(GetEpochZkProofResponse {
                start_height: pis.start_height,
                end_height: pis.end_height,
                version: u32::from(proof.version),
                trace_rows: proof.trace_rows,
                proving_time_ms: proof.proving_time_ms,
                prev_zk_utxo_root: pis.prev_zk_state.root_to_hash256().to_vec(),
                prev_next_leaf_index: pis.prev_zk_state.next_leaf_index,
                new_zk_utxo_root: pis.new_zk_state.root_to_hash256().to_vec(),
                new_next_leaf_index: pis.new_zk_state.next_leaf_index,
                total_coinbase_sats: pis.total_coinbase,
                total_fees_sats: pis.total_fees,
                total_pegin_sats: pis.total_pegin,
                total_pegout_sats: pis.total_pegout,
                last_block_hash: pis.last_block_hash.to_vec(),
                last_utreexo_root_hash: pis.last_utreexo_root_hash.to_vec(),
                proof_commitment_hash: commitment_hash.to_vec(),
                proof_bytes: encoded,
            }))
        })
        .await
    }

    async fn verify_epoch_zk_proof(
        &self,
        request: Request<VerifyEpochZkProofRequest>,
    ) -> Result<Response<VerifyEpochZkProofResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        self.run_unary("VerifyEpochZkProof", &metadata, async {
            let (proof, rem) = postcard::take_from_bytes::<ZkEpochProof>(&req.proof_bytes)
                .map_err(|e| {
                    Status::invalid_argument(format!("invalid ZkEpochProof bytes: {e}"))
                })?;
            if !rem.is_empty() {
                return Err(Status::invalid_argument(
                    "trailing bytes in ZkEpochProof payload",
                ));
            }
            let start_height = proof.public_inputs.start_height;
            let end_height = proof.public_inputs.end_height;
            let new_zk_utxo_root = proof.public_inputs.new_zk_state.root_to_hash256().to_vec();
            let new_next_leaf_index = proof.public_inputs.new_zk_state.next_leaf_index;
            match self.state.handle.verify_zk_epoch_proof(proof).await {
                Ok(()) => Ok(Response::new(VerifyEpochZkProofResponse {
                    valid: true,
                    start_height,
                    end_height,
                    new_zk_utxo_root,
                    new_next_leaf_index,
                    error: String::new(),
                })),
                Err(e) => Ok(Response::new(VerifyEpochZkProofResponse {
                    valid: false,
                    start_height,
                    end_height,
                    new_zk_utxo_root,
                    new_next_leaf_index,
                    error: e.to_string(),
                })),
            }
        })
        .await
    }
}

pub async fn spawn_grpc_server(
    addr: SocketAddr,
    state: GrpcState,
) -> Result<GrpcServerHandle, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    let (health_reporter, health_service) = tonic_health::server::health_reporter();
    health_reporter
        .set_serving::<QtreexoNodeServer<QtreexoGrpcService>>()
        .await;

    let reflection_v1 = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(FILE_DESCRIPTOR_SET)
        .register_encoded_file_descriptor_set(tonic_health::pb::FILE_DESCRIPTOR_SET)
        .build_v1()
        .map_err(|e| {
            std::io::Error::other(format!("failed to build gRPC reflection v1 service: {e}"))
        })?;

    let reflection_v1alpha = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(FILE_DESCRIPTOR_SET)
        .register_encoded_file_descriptor_set(tonic_health::pb::FILE_DESCRIPTOR_SET)
        .build_v1alpha()
        .map_err(|e| {
            std::io::Error::other(format!(
                "failed to build gRPC reflection v1alpha service: {e}"
            ))
        })?;

    let interceptor = GrpcAuthRateLimitInterceptor {
        api_guard: state.api_guard.clone(),
        metrics: state.metrics.clone(),
    };

    let node_service = InterceptedService::new(
        QtreexoNodeServer::new(QtreexoGrpcService::new(state))
            .max_decoding_message_size(MAX_GRPC_DECODING_BYTES)
            .max_encoding_message_size(MAX_GRPC_ENCODING_BYTES)
            .accept_compressed(CompressionEncoding::Zstd)
            .send_compressed(CompressionEncoding::Zstd),
        interceptor.clone(),
    );
    let reflection_v1 = InterceptedService::new(reflection_v1, interceptor.clone());
    let reflection_v1alpha = InterceptedService::new(reflection_v1alpha, interceptor);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let shutdown_reporter = health_reporter.clone();

    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .tcp_nodelay(true)
            .concurrency_limit_per_connection(64)
            .http2_keepalive_interval(Some(Duration::from_secs(30)))
            .http2_keepalive_timeout(Some(Duration::from_secs(10)))
            .add_service(health_service)
            .add_service(reflection_v1)
            .add_service(reflection_v1alpha)
            .add_service(node_service)
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                let _ = shutdown_rx.await;
                shutdown_reporter
                    .set_service_status("", tonic_health::ServingStatus::NotServing)
                    .await;
                shutdown_reporter
                    .set_not_serving::<QtreexoNodeServer<QtreexoGrpcService>>()
                    .await;
            })
            .await;
    });

    Ok(GrpcServerHandle {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
    })
}
