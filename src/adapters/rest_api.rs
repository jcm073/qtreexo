use crate::adapters::api_guard::{ApiGuard, GuardRejection};
use crate::adapters::committee_file::{CommitteeScheduleJson, CommitteeUpdateJson};
use crate::adapters::mempool::MempoolSummary;
use crate::adapters::node_actor::{BalanceInfo, NodeError, NodeHandle, NodeStatus};
use crate::adapters::observability::{
    QtreexoMetrics, extract_http_context, prometheus_http_response,
};
use crate::adapters::vault_file::{VaultUpdateJson, VaultsJson};
use crate::domain::crypto::{PqKem, PqKemPublicKey, PqKemSecretKey, PqSealedEnvelope};
use crate::domain::l1::{L1AnchorRecord, PegOutReceipt};
use crate::domain::model::{Block, Transaction};
use crate::ports::settlement::SettlementError;
use crate::ports::zk_prover::{
    ZkAccumulatorState, ZkBlockProof, ZkBlockPublicInputs, ZkEpochProof, ZkEpochPublicInputs,
    ZkProverError,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Path, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use prometheus::Registry;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Associated data bound into `POST /tx/sealed` ML-KEM-768 + ChaCha20-Poly1305 envelopes.
pub const SEALED_TX_AAD: &[u8] = b"blockchain/rpc/tx_sealed/v1";

#[derive(Clone)]
pub struct RpcState {
    pub handle: NodeHandle,
    pub kem_keypair: Option<Arc<(PqKemSecretKey, PqKemPublicKey)>>,
    pub api_guard: Option<Arc<ApiGuard>>,
    pub metrics: Arc<QtreexoMetrics>,
    pub prometheus_registry: Option<Registry>,
}

impl RpcState {
    pub fn new(
        handle: NodeHandle,
        kem_keypair: Option<Arc<(PqKemSecretKey, PqKemPublicKey)>>,
    ) -> Self {
        Self {
            handle,
            kem_keypair,
            api_guard: None,
            metrics: Arc::new(QtreexoMetrics::from_global()),
            prometheus_registry: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SubmitTxRequest {
    pub tx_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SubmitSealedTxRequest {
    pub envelope_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SubmitTxResponse {
    pub txid: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KemPubkeyResponse {
    pub algorithm: String,
    pub public_key_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BlockResponse {
    pub hash: String,
    pub block: Block,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ZkProofResponse {
    pub height: u64,
    pub version: u8,
    pub verified: bool,
    pub trace_rows: u32,
    pub proving_time_ms: u64,
    pub proof_size_bytes: usize,
    pub public_inputs: ZkBlockPublicInputs,
    pub proof_hex: String,
}

impl ZkProofResponse {
    fn from_proof(proof: ZkBlockProof, verified: bool) -> Self {
        Self {
            height: proof.public_inputs.height,
            version: proof.version,
            verified,
            trace_rows: proof.trace_rows,
            proving_time_ms: proof.proving_time_ms,
            proof_size_bytes: proof.proof_bytes.len(),
            public_inputs: proof.public_inputs,
            proof_hex: hex::encode(&proof.proof_bytes),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ZkAccumulatorResponse {
    pub height: u64,
    pub root: [u32; 8],
    pub root_hex: String,
    pub next_leaf_index: u64,
}

impl ZkAccumulatorResponse {
    fn from_state(height: u64, state: ZkAccumulatorState) -> Self {
        Self {
            height,
            root: state.root,
            root_hex: hex::encode(state.root_to_hash256()),
            next_leaf_index: state.next_leaf_index,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ZkEpochProofResponse {
    pub start_height: u64,
    pub end_height: u64,
    pub version: u8,
    pub verified: bool,
    pub trace_rows: u32,
    pub proving_time_ms: u64,
    pub proof_size_bytes: usize,
    pub proof_commitment_hex: String,
    pub public_inputs: ZkEpochPublicInputs,
    pub proof_hex: String,
}

impl ZkEpochProofResponse {
    fn from_proof(proof: ZkEpochProof, verified: bool) -> Result<Self, ZkProverError> {
        let commitment_hex = hex::encode(proof.commitment_hash()?);
        Ok(Self {
            start_height: proof.public_inputs.start_height,
            end_height: proof.public_inputs.end_height,
            version: proof.version,
            verified,
            trace_rows: proof.trace_rows,
            proving_time_ms: proof.proving_time_ms,
            proof_size_bytes: proof.proof_bytes.len(),
            proof_commitment_hex: commitment_hex,
            public_inputs: proof.public_inputs,
            proof_hex: hex::encode(&proof.proof_bytes),
        })
    }
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<NodeError> for ApiError {
    fn from(err: NodeError) -> Self {
        let status = match &err {
            NodeError::PegOutProofPending { .. } => StatusCode::ACCEPTED,
            NodeError::PegOutProofConflict { .. } => StatusCode::CONFLICT,
            NodeError::Mempool(_) | NodeError::Domain(_) | NodeError::InvalidPegOut(_) => {
                StatusCode::BAD_REQUEST
            }
            NodeError::Settlement(SettlementError::NotConfigured(_)) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            NodeError::Settlement(
                SettlementError::InvalidOriginOutput(_) | SettlementError::OriginNotFound(_),
            ) => StatusCode::BAD_REQUEST,
            NodeError::Settlement(_) => StatusCode::BAD_GATEWAY,
            NodeError::ZkProver(ZkProverError::NotConfigured(_)) => StatusCode::SERVICE_UNAVAILABLE,
            NodeError::ZkProver(ZkProverError::BlockNotFound(_)) => StatusCode::NOT_FOUND,
            NodeError::ZkProver(
                ZkProverError::InvalidWitness(_)
                | ZkProverError::Verification(_)
                | ZkProverError::Serialization(_)
                | ZkProverError::Compression(_),
            ) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

fn normalize_rest_route(path: &str) -> &'static str {
    match path {
        "/health" => "/health",
        "/metrics" => "/metrics",
        "/mempool" => "/mempool",
        "/tx" => "/tx",
        "/kem/pubkey" => "/kem/pubkey",
        "/tx/sealed" => "/tx/sealed",
        "/l1/pegouts" => "/l1/pegouts",
        "/l1/anchors" => "/l1/anchors",
        "/l1/anchor" => "/l1/anchor",
        "/anchoring" => "/anchoring",
        "/anchoring/check" => "/anchoring/check",
        _ if path.starts_with("/blocks/") && path.ends_with("/zk-proof") => {
            "/blocks/{height}/zk-proof"
        }
        _ if path.starts_with("/zk/accumulator/") => "/zk/accumulator/{height}",
        _ if path.starts_with("/zk/epochs/") && path.ends_with("/proof") => {
            "/zk/epochs/{start_height}/{end_height}/proof"
        }
        _ if path.starts_with("/blocks/") => "/blocks/{height}",
        _ if path.starts_with("/address/") && path.ends_with("/balance") => {
            "/address/{pk_hash}/balance"
        }
        _ if path.starts_with("/l1/pegouts/") && path.ends_with("/proof") => {
            "/l1/pegouts/{txid}/{vout}/proof"
        }
        _ => "other",
    }
}

async fn rest_observability_and_guard(
    State(state): State<RpcState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let route_label = normalize_rest_route(&path);
    // Keep `/health` open for Kubernetes/LB liveness probes; require bearer token on `/metrics` & all data routes.
    let require_auth = path != "/health";

    if let Some(ref guard) = state.api_guard {
        let client_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let auth_header = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        match guard.check_request(client_ip, auth_header, require_auth) {
            Ok(()) => {}
            Err(GuardRejection::Unauthorized) => {
                state.metrics.record_api_rejected("rest", "unauthorized");
                return ApiError::new(StatusCode::UNAUTHORIZED, "missing or invalid bearer token")
                    .into_response();
            }
            Err(GuardRejection::RateLimited) => {
                state.metrics.record_api_rejected("rest", "rate_limited");
                let mut resp = ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded")
                    .into_response();
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                return resp;
            }
        }
    }

    let start = Instant::now();
    let parent_cx = extract_http_context(req.headers());
    let span = tracing::info_span!(
        "rest.request",
        http.method = %method,
        http.route = route_label,
        http.status_code = tracing::field::Empty
    );
    let _ = span.set_parent(parent_cx);

    let resp = next.run(req).instrument(span.clone()).await;
    let status_u16 = resp.status().as_u16();
    span.record("http.status_code", i64::from(status_u16));
    let status_str = status_u16.to_string();
    state.metrics.record_api_request(
        "rest",
        route_label,
        &status_str,
        start.elapsed().as_secs_f64(),
    );
    resp
}

pub fn build_router(state: RpcState) -> Router {
    let guard_state = state.clone();
    Router::new()
        .route("/health", get(get_health))
        .route("/metrics", get(get_metrics))
        .route("/blocks/{height}", get(get_block))
        .route(
            "/blocks/{height}/zk-proof",
            get(get_block_zk_proof).post(post_block_zk_proof),
        )
        .route("/zk/accumulator/{height}", get(get_zk_accumulator))
        .route(
            "/zk/epochs/{start_height}/{end_height}/proof",
            get(get_epoch_zk_proof).post(post_epoch_zk_proof),
        )
        .route("/address/{pk_hash}/balance", get(get_balance))
        .route("/mempool", get(get_mempool))
        .route("/tx", post(post_tx))
        .route("/kem/pubkey", get(get_kem_pubkey))
        .route("/tx/sealed", post(post_sealed_tx))
        .route("/l1/pegouts", get(get_l1_pegouts))
        .route("/l1/pegouts/{txid}/{vout}/proof", get(get_l1_pegout_proof))
        .route("/l1/anchors", get(get_l1_anchors))
        .route("/l1/anchor", post(post_l1_anchor))
        .route("/anchoring", get(get_anchoring))
        .route(
            "/anchoring/check",
            post(post_anchoring_check).layer(axum::extract::DefaultBodyLimit::max(
                crate::adapters::anchor_signer::MAX_SIGN_REQUEST_BYTES,
            )),
        )
        .route("/committee", get(get_committee))
        .route("/committee/updates", post(post_committee_update))
        .route("/vaults", get(get_vaults))
        .route("/vaults/updates", post(post_vault_update))
        .layer(middleware::from_fn_with_state(
            guard_state,
            rest_observability_and_guard,
        ))
        .with_state(state)
}

/// Committee schedule: epochs (with hashes and members), the one in force, any pending one.
async fn get_committee(
    State(state): State<RpcState>,
) -> Result<Json<CommitteeScheduleJson>, ApiError> {
    let status = state.handle.status().await?;
    let schedule = state.handle.committee_schedule().await?;
    let pooled = state.handle.pending_committee_update().await?;
    Ok(Json(CommitteeScheduleJson::new(
        status.chain_id,
        status.height,
        &schedule,
        pooled.map(|u| u.new_epoch),
    )))
}

#[derive(Serialize)]
struct SubmitCommitteeUpdateResponse {
    /// `false` when the same update was already pooled.
    accepted: bool,
    new_epoch: u32,
}

/// Submits a fully approved committee update (proposal file) to this node's pool; it is
/// gossiped to the other nodes and included by the next block builder.
async fn post_committee_update(
    State(state): State<RpcState>,
    Json(req): Json<CommitteeUpdateJson>,
) -> Result<Json<SubmitCommitteeUpdateResponse>, ApiError> {
    let (chain_id, parent, update) = req
        .decode()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let status = state.handle.status().await?;
    if chain_id != status.chain_id {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "update chain_id does not match this node",
        ));
    }
    let latest = state.handle.committee_schedule().await?.latest().clone();
    if parent.committee_hash != latest.committee_hash {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "update was approved for committee {}, but the latest committee is {}",
                hex::encode(parent.committee_hash),
                hex::encode(latest.committee_hash)
            ),
        ));
    }
    let new_epoch = update.new_epoch;
    let accepted = state.handle.submit_committee_update(update).await?;
    Ok(Json(SubmitCommitteeUpdateResponse {
        accepted,
        new_epoch,
    }))
}

/// Peg-In vaults: the deposit address now, every vault with its L1 window, any pooled update
/// and what signers of a new update need (`vault_state_hash`, approving committee).
/// Anchoring rules in force (R7): anchor and recovery keys, applied recoveries, quarantined
/// anchors and the first one above the tip (a misused anchor key, PROTOCOL.md §6.4).
async fn get_anchoring(
    State(state): State<RpcState>,
) -> Result<Json<crate::adapters::node_actor::AnchoringStatus>, ApiError> {
    Ok(Json(state.handle.anchoring_status().await?))
}

/// Rules 3–5 of an anchor signer's policy, for the `anchor-signer` running next to this node
/// (R8b, PROTOCOL.md §5.3): `200` when this node would anchor exactly this commitment with this policy,
/// `409` with the typed refusal otherwise.
async fn post_anchoring_check(
    State(state): State<RpcState>,
    Json(req): Json<crate::adapters::anchor_signer::AnchorCheckRequest>,
) -> Result<Response, ApiError> {
    Ok(match state.handle.check_anchor_request(req).await? {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(refusal) => (StatusCode::CONFLICT, Json(refusal)).into_response(),
    })
}

async fn get_vaults(State(state): State<RpcState>) -> Result<Json<VaultsJson>, ApiError> {
    let status = state.handle.status().await?;
    let snap = state.handle.vaults().await?;
    Ok(Json(VaultsJson::new(status.chain_id, &snap).map_err(
        |e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    )?))
}

#[derive(Serialize)]
struct SubmitVaultUpdateResponse {
    /// `false` when the same update was already pooled.
    accepted: bool,
}

/// Submits a fully signed vault update (proposal file) to this node's pool; the block
/// builder includes it once no other vault change is pending or draining.
async fn post_vault_update(
    State(state): State<RpcState>,
    Json(req): Json<VaultUpdateJson>,
) -> Result<Json<SubmitVaultUpdateResponse>, ApiError> {
    let proposal = req
        .decode()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let status = state.handle.status().await?;
    if proposal.chain_id != status.chain_id {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "update chain_id does not match this node",
        ));
    }
    let snap = state.handle.vaults().await?;
    if proposal.vault_state_hash != snap.state_hash {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "update was signed for another vault state (see GET /vaults vault_state_hash)",
        ));
    }
    let accepted = state.handle.submit_vault_update(proposal.update).await?;
    Ok(Json(SubmitVaultUpdateResponse { accepted }))
}

async fn get_health(State(state): State<RpcState>) -> Result<Json<NodeStatus>, ApiError> {
    Ok(Json(state.handle.status().await?))
}

async fn get_metrics(State(state): State<RpcState>) -> Response {
    match state.prometheus_registry {
        Some(ref registry) => prometheus_http_response(registry),
        None => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Prometheus metrics registry is not enabled on this node",
        )
        .into_response(),
    }
}

async fn get_block(
    State(state): State<RpcState>,
    Path(height): Path<u64>,
) -> Result<Json<BlockResponse>, ApiError> {
    match state.handle.get_block_package(height).await? {
        Some(pkg) => {
            let hash = hex::encode(pkg.block.hash());
            Ok(Json(BlockResponse {
                hash,
                block: pkg.block,
            }))
        }
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("block at height {height} not found"),
        )),
    }
}

async fn get_balance(
    State(state): State<RpcState>,
    Path(pk_hash_hex): Path<String>,
) -> Result<Json<BalanceInfo>, ApiError> {
    let bytes = hex::decode(&pk_hash_hex)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid hex address"))?;
    let pk_hash: [u8; 32] = bytes.try_into().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "address must be a 32-byte hex string",
        )
    })?;
    Ok(Json(state.handle.get_balance(pk_hash).await?))
}

async fn get_mempool(State(state): State<RpcState>) -> Result<Json<MempoolSummary>, ApiError> {
    Ok(Json(state.handle.get_mempool_info().await?))
}

async fn post_tx(
    State(state): State<RpcState>,
    Json(req): Json<SubmitTxRequest>,
) -> Result<Json<SubmitTxResponse>, ApiError> {
    let raw = match hex::decode(&req.tx_hex) {
        Ok(r) => r,
        Err(_) => {
            state.metrics.record_tx_submitted("rest", false, "rejected");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid hex payload",
            ));
        }
    };
    let tx = match Transaction::deserialize(&raw) {
        Ok(t) => t,
        Err(e) => {
            state.metrics.record_tx_submitted("rest", false, "rejected");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid tx encoding: {e}"),
            ));
        }
    };
    match state.handle.submit_tx(tx).await {
        Ok(txid) => {
            state.metrics.record_tx_submitted("rest", false, "accepted");
            Ok(Json(SubmitTxResponse {
                txid: hex::encode(txid),
            }))
        }
        Err(err) => {
            state.metrics.record_tx_submitted("rest", false, "rejected");
            Err(err.into())
        }
    }
}

async fn get_kem_pubkey(
    State(state): State<RpcState>,
) -> Result<Json<KemPubkeyResponse>, ApiError> {
    let (_, ek) = state.kem_keypair.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ML-KEM-768 sealed submission is not enabled on this node",
        )
    })?;
    Ok(Json(KemPubkeyResponse {
        algorithm: "ML-KEM-768+BLAKE3-KDF+ChaCha20Poly1305".to_string(),
        public_key_hex: hex::encode(&ek.0),
    }))
}

async fn post_sealed_tx(
    State(state): State<RpcState>,
    Json(req): Json<SubmitSealedTxRequest>,
) -> Result<Json<SubmitTxResponse>, ApiError> {
    let Some((dk, _)) = state.kem_keypair.as_deref() else {
        state.metrics.record_tx_submitted("rest", true, "rejected");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ML-KEM-768 sealed submission is not enabled on this node",
        ));
    };
    let Ok(env_bytes) = hex::decode(&req.envelope_hex) else {
        state.metrics.record_tx_submitted("rest", true, "rejected");
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid envelope hex",
        ));
    };
    let envelope: PqSealedEnvelope = match postcard::from_bytes(&env_bytes) {
        Ok(env) => env,
        Err(e) => {
            state.metrics.record_tx_submitted("rest", true, "rejected");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid envelope encoding: {e}"),
            ));
        }
    };

    let Ok(plaintext) = PqKem::open_envelope(dk, SEALED_TX_AAD, &envelope) else {
        state.metrics.record_tx_submitted("rest", true, "rejected");
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "failed to decrypt or authenticate ML-KEM-768 sealed envelope",
        ));
    };

    let tx = match Transaction::deserialize(&plaintext) {
        Ok(t) => t,
        Err(e) => {
            state.metrics.record_tx_submitted("rest", true, "rejected");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid tx payload: {e}"),
            ));
        }
    };
    match state.handle.submit_tx(tx).await {
        Ok(txid) => {
            state.metrics.record_tx_submitted("rest", true, "accepted");
            Ok(Json(SubmitTxResponse {
                txid: hex::encode(txid),
            }))
        }
        Err(err) => {
            state.metrics.record_tx_submitted("rest", true, "rejected");
            Err(err.into())
        }
    }
}

async fn get_l1_pegouts(
    State(state): State<RpcState>,
) -> Result<Json<Vec<PegOutReceipt>>, ApiError> {
    Ok(Json(state.handle.list_pegouts(0).await?))
}

/// `?from_epoch=N`: start the proof's epoch chain at an epoch the verifier already trusts
/// (default: the genesis committee). `?allow_unanchored=true`: export without the L1 anchor
/// link (inspection only; a custodian paying the Peg-Out must not accept such a proof).
#[derive(Debug, Default, Deserialize)]
struct PegOutProofQuery {
    from_epoch: Option<u32>,
    #[serde(default)]
    allow_unanchored: bool,
}

/// Body of a `202 Accepted` answer while the proof's L1 anchor is not mature yet.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PegOutProofPendingJson {
    pub status: String,
    pub burn_height: u64,
    pub anchored_height: Option<u64>,
    pub reason: String,
}

/// Seconds a client should wait before asking again for a pending proof.
const PEGOUT_PROOF_RETRY_AFTER_SECS: u64 = 30;

async fn get_l1_pegout_proof(
    State(state): State<RpcState>,
    Path((txid_hex, vout)): Path<(String, u32)>,
    Query(query): Query<PegOutProofQuery>,
) -> Result<Response, ApiError> {
    let bytes = hex::decode(&txid_hex)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid hex txid"))?;
    let txid: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "txid must be a 32-byte hex string"))?;
    match state
        .handle
        .get_pegout_proof(txid, vout, query.from_epoch, query.allow_unanchored)
        .await
    {
        Ok(Some(proof)) => Ok(Json(proof).into_response()),
        Ok(None) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("peg-out receipt {txid_hex}:{vout} not found"),
        )),
        Err(NodeError::PegOutProofPending {
            burn_height,
            anchored_height,
            reason,
        }) => Ok((
            StatusCode::ACCEPTED,
            [(
                header::RETRY_AFTER,
                PEGOUT_PROOF_RETRY_AFTER_SECS.to_string(),
            )],
            Json(PegOutProofPendingJson {
                status: "pending".into(),
                burn_height,
                anchored_height,
                reason,
            }),
        )
            .into_response()),
        Err(e) => Err(e.into()),
    }
}

async fn get_l1_anchors(
    State(state): State<RpcState>,
) -> Result<Json<Vec<L1AnchorRecord>>, ApiError> {
    Ok(Json(state.handle.list_l1_anchors().await?))
}

async fn post_l1_anchor(State(state): State<RpcState>) -> Result<Json<L1AnchorRecord>, ApiError> {
    Ok(Json(state.handle.publish_l1_anchor(None).await?))
}

async fn get_block_zk_proof(
    State(state): State<RpcState>,
    Path(height): Path<u64>,
) -> Result<Json<ZkProofResponse>, ApiError> {
    let Some(proof) = state.handle.get_zk_proof(height).await? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("zk-stark proof for block {height} not found"),
        ));
    };
    state.handle.verify_zk_proof(proof.clone()).await?;
    Ok(Json(ZkProofResponse::from_proof(proof, true)))
}

async fn post_block_zk_proof(
    State(state): State<RpcState>,
    Path(height): Path<u64>,
) -> Result<Json<ZkProofResponse>, ApiError> {
    let proof = state.handle.prove_block_at_height(height).await?;
    state.handle.verify_zk_proof(proof.clone()).await?;
    Ok(Json(ZkProofResponse::from_proof(proof, true)))
}

async fn get_zk_accumulator(
    State(state): State<RpcState>,
    Path(height): Path<u64>,
) -> Result<Json<ZkAccumulatorResponse>, ApiError> {
    let Some(acc) = state.handle.get_zk_state_root(height).await? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("poseidon2 accumulator state for block {height} not found"),
        ));
    };
    Ok(Json(ZkAccumulatorResponse::from_state(height, acc)))
}

async fn get_epoch_zk_proof(
    State(state): State<RpcState>,
    Path((start_height, end_height)): Path<(u64, u64)>,
) -> Result<Json<ZkEpochProofResponse>, ApiError> {
    let Some(proof) = state
        .handle
        .get_zk_epoch_proof(start_height, end_height)
        .await?
    else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("zk-stark epoch proof for {start_height}..={end_height} not found"),
        ));
    };
    state.handle.verify_zk_epoch_proof(proof.clone()).await?;
    let resp = ZkEpochProofResponse::from_proof(proof, true).map_err(NodeError::from)?;
    Ok(Json(resp))
}

async fn post_epoch_zk_proof(
    State(state): State<RpcState>,
    Path((start_height, end_height)): Path<(u64, u64)>,
) -> Result<Json<ZkEpochProofResponse>, ApiError> {
    let proof = state.handle.prove_epoch(start_height, end_height).await?;
    state.handle.verify_zk_epoch_proof(proof.clone()).await?;
    let resp = ZkEpochProofResponse::from_proof(proof, true).map_err(NodeError::from)?;
    Ok(Json(resp))
}

pub struct RpcServerHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RpcServerHandle {
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub async fn spawn_rpc_server(
    addr: SocketAddr,
    state: RpcState,
) -> Result<RpcServerHandle, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    Ok(RpcServerHandle {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
    })
}
