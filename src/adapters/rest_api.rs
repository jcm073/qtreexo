use crate::adapters::mempool::MempoolSummary;
use crate::adapters::node_actor::{BalanceInfo, NodeError, NodeHandle, NodeStatus};
use crate::domain::crypto::{PqKem, PqKemPublicKey, PqKemSecretKey, PqSealedEnvelope};
use crate::domain::model::{Block, Transaction};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Associated data bound into `POST /tx/sealed` ML-KEM-768 + ChaCha20-Poly1305 envelopes.
pub const SEALED_TX_AAD: &[u8] = b"blockchain/rpc/tx_sealed/v1";

#[derive(Clone)]
pub struct RpcState {
    pub handle: NodeHandle,
    pub kem_keypair: Option<Arc<(PqKemSecretKey, PqKemPublicKey)>>,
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
        let status = match err {
            NodeError::Mempool(_) | NodeError::Domain(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorBody { error: self.message })).into_response()
    }
}

pub fn build_router(state: RpcState) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/blocks/{height}", get(get_block))
        .route("/address/{pk_hash}/balance", get(get_balance))
        .route("/mempool", get(get_mempool))
        .route("/tx", post(post_tx))
        .route("/kem/pubkey", get(get_kem_pubkey))
        .route("/tx/sealed", post(post_sealed_tx))
        .with_state(state)
}

async fn get_health(State(state): State<RpcState>) -> Result<Json<NodeStatus>, ApiError> {
    Ok(Json(state.handle.status().await?))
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
    let raw = hex::decode(&req.tx_hex)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid hex payload"))?;
    let tx = Transaction::deserialize(&raw)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("invalid tx encoding: {e}")))?;
    let txid = state.handle.submit_tx(tx).await?;
    Ok(Json(SubmitTxResponse {
        txid: hex::encode(txid),
    }))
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
    let (dk, _) = state.kem_keypair.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ML-KEM-768 sealed submission is not enabled on this node",
        )
    })?;
    let env_bytes = hex::decode(&req.envelope_hex)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid envelope hex"))?;
    let envelope: PqSealedEnvelope = postcard::from_bytes(&env_bytes).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("invalid envelope encoding: {e}"),
        )
    })?;

    let plaintext = PqKem::open_envelope(dk, SEALED_TX_AAD, &envelope).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "failed to decrypt or authenticate ML-KEM-768 sealed envelope",
        )
    })?;

    let tx = Transaction::deserialize(&plaintext)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("invalid tx payload: {e}")))?;
    let txid = state.handle.submit_tx(tx).await?;
    Ok(Json(SubmitTxResponse {
        txid: hex::encode(txid),
    }))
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
        let _ = axum::serve(listener, router)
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
