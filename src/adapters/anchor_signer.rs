//! R8b: remote anchor signers (PROTOCOL.md §5.2–§5.6).
//!
//! The Bridge holds no anchor key in production. It builds the anchor transaction and asks
//! every signer of the policy in force for a signature; each `qtreexo anchor-signer` runs next
//! to a full node of its own operator and signs only when every rule of its policy holds
//! (PROTOCOL.md §5.3): the transaction has exactly the anchor shape, the fee is bounded, the commitment is
//! byte for byte what its own node computes for that height (block hash, Utreexo root, Peg-Out
//! root and, for `QTRZ`, the epoch proof and the ZK state chain), the policy is the one in
//! force, and the signing frequency is bounded. A signature is a pure function of the key and
//! the transaction (BIP-340 with fresh aux randomness, `SIGHASH_DEFAULT`): no session state.
//!
//! The Bridge collects from all signers, waits a short grace after the m-th valid signature
//! and draws which m sign at random among the valid ones, so the witness reveals neither
//! latency nor a fixed pair (D40, PROTOCOL.md §5.5).

use crate::adapters::anchor_recovery_tx::PackagePolicy;
use crate::adapters::api_guard::ApiGuard;
use crate::adapters::bitcoin_taproot::{
    ANCHOR_DUST_SATS, TaprootKeypair, build_anchor_op_return, derive_anchor_p2mr_output,
    derive_anchor_taproot_output,
};
use crate::adapters::observability::{QtreexoMetrics, prometheus_http_response};
use crate::adapters::threshold_spend::{self, QuorumSignature};
use crate::domain::anchor_recovery::SignerPolicy;
use crate::domain::l1::L2AnchorCommitment;
use crate::ports::zk_prover::ZkEpochProof;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::{Keypair, Message};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Version of [`AnchorSignRequest`].
pub const SIGN_REQUEST_VERSION: u8 = 1;
/// Epoch proofs a request may carry (the anchored epoch plus a catch-up chain for a signer
/// whose own node lags in the ZK state chain).
pub const MAX_EPOCH_PROOFS_PER_REQUEST: usize = 8;
/// Body limit of a signing request and of the node check it relays.
pub const MAX_SIGN_REQUEST_BYTES: usize = 32 * 1024 * 1024;
/// Default wait for all signers before giving up on the round (PROTOCOL.md §5.5).
pub const DEFAULT_ROUND_TIMEOUT: Duration = Duration::from_secs(10);
/// Default wait for the remaining signers after the m-th valid signature (D40).
pub const DEFAULT_SIGNER_GRACE: Duration = Duration::from_millis(2_000);

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Why a signer (or the node it relies on) refused to sign. Every refusal is logged by the
/// signer; [`AnchorRefusal::is_alert`] ones mean a compromised Bridge or a lagging own node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum AnchorRefusal {
    #[error("malformed request: {detail}")]
    Malformed { detail: String },
    #[error("this signer's key is not in the requested policy")]
    KeyNotInPolicy,
    #[error("an anchor transaction has exactly one input")]
    InputCount,
    #[error("the input does not spend the policy's script")]
    ForeignInput,
    #[error("unexpected outputs: {detail}")]
    UnexpectedOutputs { detail: String },
    #[error("fee of {fee_sats} sats above the limit of {max_sats}")]
    FeeTooHigh { fee_sats: u64, max_sats: u64 },
    #[error("feerate of {feerate} sat/vB above the limit of {max}")]
    FeerateTooHigh { feerate: u64, max: u64 },
    #[error("L2 height {height} below the last signed height {last}")]
    HeightBelowLast { height: u64, last: u64 },
    #[error(
        "L2 height {height} was signed {elapsed_secs}s ago spending another output; \
         re-signing waits {min_secs}s"
    )]
    ResignTooSoon {
        height: u64,
        elapsed_secs: u64,
        min_secs: u64,
    },
    #[error("a new height was signed {elapsed_secs}s ago; at most one every {min_secs}s")]
    TooFrequent { elapsed_secs: u64, min_secs: u64 },
    #[error("own node unreachable: {detail}")]
    NodeUnreachable { detail: String },
    #[error("own node is not live (anchor scan pending or stale tip)")]
    NodeNotLive,
    #[error("own node is in the anchor conflict state")]
    AnchorConflict,
    #[error("commitment chain id {got:#010x}, own node runs {expected:#010x}")]
    ChainIdMismatch { got: u32, expected: u32 },
    #[error("L2 height {height} above the own node's tip {tip}")]
    HeightAboveTip { height: u64, tip: u64 },
    #[error("block hash differs from the own node's block at that height")]
    BlockHashMismatch,
    #[error("Utreexo root differs from the own node's block")]
    UtreexoRootMismatch,
    #[error("Peg-Out root differs from the own node's receipts")]
    PegoutRootMismatch,
    #[error("the policy's script is not in the anchor set in force")]
    RetiredSignerSet,
    #[error("QTRZ commitment without the epoch proof ending at its height")]
    EpochProofMissing,
    #[error("epoch proof rejected: {detail}")]
    ZkProofInvalid { detail: String },
    #[error("own node knows the ZK state chain only up to height {known_height}")]
    ZkStateGap { known_height: u64 },
    #[error("epoch proof ZK state differs from the own node's chain of ZK states")]
    ZkStateMismatch,
    #[error("the QTRZ extension does not match the epoch proof")]
    ZkExtensionMismatch,
    #[error("signer error: {detail}")]
    Internal { detail: String },
}

impl AnchorRefusal {
    /// Low-cardinality label for metrics.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed { .. } => "malformed",
            Self::KeyNotInPolicy => "key_not_in_policy",
            Self::InputCount => "input_count",
            Self::ForeignInput => "foreign_input",
            Self::UnexpectedOutputs { .. } => "unexpected_outputs",
            Self::FeeTooHigh { .. } => "fee_too_high",
            Self::FeerateTooHigh { .. } => "feerate_too_high",
            Self::HeightBelowLast { .. } => "height_below_last",
            Self::ResignTooSoon { .. } => "resign_too_soon",
            Self::TooFrequent { .. } => "too_frequent",
            Self::NodeUnreachable { .. } => "node_unreachable",
            Self::NodeNotLive => "node_not_live",
            Self::AnchorConflict => "anchor_conflict",
            Self::ChainIdMismatch { .. } => "chain_id_mismatch",
            Self::HeightAboveTip { .. } => "height_above_tip",
            Self::BlockHashMismatch => "block_hash_mismatch",
            Self::UtreexoRootMismatch => "utreexo_root_mismatch",
            Self::PegoutRootMismatch => "pegout_root_mismatch",
            Self::RetiredSignerSet => "retired_signer_set",
            Self::EpochProofMissing => "epoch_proof_missing",
            Self::ZkProofInvalid { .. } => "zk_proof_invalid",
            Self::ZkStateGap { .. } => "zk_state_gap",
            Self::ZkStateMismatch => "zk_state_mismatch",
            Self::ZkExtensionMismatch => "zk_extension_mismatch",
            Self::Internal { .. } => "internal",
        }
    }

    /// The content contradicts the own node: a compromised Bridge (or a lagging node).
    pub fn is_alert(&self) -> bool {
        matches!(
            self,
            Self::HeightAboveTip { .. }
                | Self::BlockHashMismatch
                | Self::UtreexoRootMismatch
                | Self::PegoutRootMismatch
                | Self::ZkProofInvalid { .. }
                | Self::ZkStateMismatch
                | Self::ZkExtensionMismatch
        )
    }
}

fn malformed(detail: impl std::fmt::Display) -> AnchorRefusal {
    AnchorRefusal::Malformed {
        detail: detail.to_string(),
    }
}

/// The output an anchor spends, as the Bridge declares it. A false value or script only
/// yields a signature Bitcoin rejects: the BIP-341 sighash commits to every prevout.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignPrevout {
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

/// `POST /v1/sign-anchor`: an unsigned anchor transaction and what it commits to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorSignRequest {
    pub version: u8,
    /// Unsigned transaction (consensus hex).
    pub unsigned_tx_hex: String,
    /// One per input, in order.
    pub prevouts: Vec<SignPrevout>,
    /// The policy whose script the input spends (the leaf being signed).
    pub policy: PackagePolicy,
    pub commitment: L2AnchorCommitment,
    /// `QTRZ`: postcard-encoded epoch proofs (hex), ascending and contiguous, the last one
    /// ending at the commitment height.
    #[serde(default)]
    pub epoch_proofs_hex: Vec<String>,
}

fn encode_proofs(proofs: &[ZkEpochProof]) -> Result<Vec<String>, String> {
    proofs
        .iter()
        .map(|p| {
            postcard::to_allocvec(p)
                .map(hex::encode)
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// Decodes postcard-encoded epoch proofs (hex).
pub fn decode_proofs(hexes: &[String]) -> Result<Vec<ZkEpochProof>, AnchorRefusal> {
    if hexes.len() > MAX_EPOCH_PROOFS_PER_REQUEST {
        return Err(malformed(format!(
            "{} epoch proofs, at most {MAX_EPOCH_PROOFS_PER_REQUEST}",
            hexes.len()
        )));
    }
    hexes
        .iter()
        .map(|h| {
            let raw = hex::decode(h).map_err(|e| malformed(format!("epoch proof hex: {e}")))?;
            postcard::from_bytes(&raw).map_err(|e| malformed(format!("epoch proof: {e}")))
        })
        .collect()
}

impl AnchorSignRequest {
    pub fn new(
        tx: &Transaction,
        prevouts: &[TxOut],
        policy: &SignerPolicy,
        commitment: &L2AnchorCommitment,
        epoch_proofs: &[ZkEpochProof],
    ) -> Result<Self, String> {
        Ok(Self {
            version: SIGN_REQUEST_VERSION,
            unsigned_tx_hex: bitcoin::consensus::encode::serialize_hex(tx),
            prevouts: prevouts
                .iter()
                .map(|p| SignPrevout {
                    value_sats: p.value.to_sat(),
                    script_pubkey_hex: hex::encode(p.script_pubkey.as_bytes()),
                })
                .collect(),
            policy: PackagePolicy::from_policy(policy),
            commitment: commitment.clone(),
            epoch_proofs_hex: encode_proofs(epoch_proofs)?,
        })
    }

    pub fn tx(&self) -> Result<Transaction, AnchorRefusal> {
        let raw = hex::decode(self.unsigned_tx_hex.trim()).map_err(malformed)?;
        bitcoin::consensus::deserialize(&raw).map_err(malformed)
    }

    pub fn prevouts(&self) -> Result<Vec<TxOut>, AnchorRefusal> {
        self.prevouts
            .iter()
            .map(|p| {
                Ok(TxOut {
                    value: Amount::from_sat(p.value_sats),
                    script_pubkey: ScriptBuf::from_bytes(
                        hex::decode(&p.script_pubkey_hex).map_err(malformed)?,
                    ),
                })
            })
            .collect()
    }

    pub fn signer_policy(&self) -> Result<SignerPolicy, AnchorRefusal> {
        self.policy.to_policy().map_err(malformed)
    }

    /// The same request with other epoch proofs (a catch-up chain for one signer).
    pub fn with_epoch_proofs(&self, proofs: &[ZkEpochProof]) -> Result<Self, String> {
        Ok(Self {
            epoch_proofs_hex: encode_proofs(proofs)?,
            ..self.clone()
        })
    }
}

/// `200` answer of a signer: its x-only key and BIP-340 signature (hex).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorSignResponse {
    pub key: String,
    pub signature: String,
}

/// `POST /anchoring/check` on a node: rules 3–5 of the signer policy (PROTOCOL.md §5.3), answered by the
/// signer's own node. `200` when it would anchor exactly this, `409` with an
/// [`AnchorRefusal`] otherwise.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorCheckRequest {
    pub commitment: L2AnchorCommitment,
    /// P2TR output key (hex) of the policy whose script the anchor spends.
    pub policy_output_key: String,
    /// See [`AnchorSignRequest::epoch_proofs_hex`].
    #[serde(default)]
    pub epoch_proofs_hex: Vec<String>,
}

/// The full node a signer trusts (rules 3–5).
pub trait SignerNode: Send + Sync {
    fn check(&self, req: &AnchorCheckRequest) -> Result<(), AnchorRefusal>;
}

/// Bearer header value for an optional token.
fn bearer(token: Option<&str>) -> Option<String> {
    token
        .filter(|t| !t.is_empty())
        .map(|t| format!("Bearer {t}"))
}

/// The signer's own node, over its REST API.
pub struct HttpSignerNode {
    base_url: String,
    token: Option<zeroize::Zeroizing<String>>,
    timeout_secs: u64,
}

impl HttpSignerNode {
    pub fn new(base_url: &str, token: Option<String>) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.map(zeroize::Zeroizing::new),
            timeout_secs: 30,
        }
    }
}

impl SignerNode for HttpSignerNode {
    fn check(&self, req: &AnchorCheckRequest) -> Result<(), AnchorRefusal> {
        let unreachable = |detail: String| AnchorRefusal::NodeUnreachable { detail };
        let mut call = bitreq::post(format!("{}/anchoring/check", self.base_url))
            .with_timeout(self.timeout_secs)
            .with_json(req)
            .map_err(|e| unreachable(e.to_string()))?;
        if let Some(auth) = bearer(self.token.as_deref().map(String::as_str)) {
            call = call.with_header("Authorization", auth);
        }
        let resp = call.send().map_err(|e| unreachable(e.to_string()))?;
        match resp.status_code {
            200 => Ok(()),
            409 => Err(serde_json::from_slice(resp.as_bytes())
                .unwrap_or_else(|e| unreachable(format!("unreadable refusal: {e}")))),
            code => Err(unreachable(format!(
                "HTTP {code}: {}",
                String::from_utf8_lossy(resp.as_bytes())
                    .chars()
                    .take(200)
                    .collect::<String>()
            ))),
        }
    }
}

/// Limits of a signer (rules 2 and 6 of PROTOCOL.md §5.3).
#[derive(Clone, Copy, Debug)]
pub struct SignerLimits {
    pub max_fee_sats: u64,
    pub max_feerate: u64,
    /// Re-signing a height already signed, spending another output, waits this long.
    pub min_resign_secs: u64,
    /// At most one new height every this many seconds.
    pub min_interval_secs: u64,
}

impl Default for SignerLimits {
    fn default() -> Self {
        Self {
            max_fee_sats: 5_000,
            max_feerate: 50,
            min_resign_secs: 600,
            min_interval_secs: 60,
        }
    }
}

/// What a signer remembers between requests (rule 6): the only persisted state.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignerState {
    pub last_height: Option<u64>,
    /// When `last_height` was last signed (unix seconds).
    pub last_signed_at: u64,
    /// When a height above the previous one was first signed (unix seconds).
    pub last_new_height_at: u64,
    /// Outputs (`txid:vout`) spent by the signatures of `last_height`: a transaction spending
    /// them again conflicts with those, so at most one of them confirms.
    pub last_inputs: Vec<String>,
}

fn input_ids(tx: &Transaction) -> Vec<String> {
    tx.input
        .iter()
        .map(|i| i.previous_output.to_string())
        .collect()
}

/// Rule 1: exactly the anchor shape of [`crate::adapters::bitcoin_taproot::build_unsigned_anchor_tx`].
fn check_shape(
    tx: &Transaction,
    prevouts: &[TxOut],
    policy_spk: &ScriptBuf,
    commitment: &L2AnchorCommitment,
) -> Result<(), AnchorRefusal> {
    if tx.input.len() != 1 || prevouts.len() != 1 {
        return Err(AnchorRefusal::InputCount);
    }
    if &prevouts[0].script_pubkey != policy_spk {
        return Err(AnchorRefusal::ForeignInput);
    }
    let unexpected = |detail: &str| AnchorRefusal::UnexpectedOutputs {
        detail: detail.to_string(),
    };
    if !(2..=3).contains(&tx.output.len()) {
        return Err(unexpected(
            "commitment, OP_RETURN and an optional change only",
        ));
    }
    let p2tr = derive_anchor_taproot_output(commitment)
        .map_err(malformed)?
        .0;
    let p2mr = derive_anchor_p2mr_output(commitment).map_err(malformed)?.0;
    let commit = &tx.output[0];
    if commit.script_pubkey != p2tr && commit.script_pubkey != p2mr {
        return Err(unexpected(
            "output 0 is not the commitment output of the requested commitment",
        ));
    }
    // Its leaf ends in OP_TRUE: whoever learns the commitment can spend it.
    if commit.value.to_sat() != ANCHOR_DUST_SATS {
        return Err(unexpected(
            "the commitment output must carry exactly the dust value",
        ));
    }
    let op_return = build_anchor_op_return(commitment).map_err(malformed)?;
    if tx.output[1].script_pubkey != op_return || tx.output[1].value != Amount::ZERO {
        return Err(unexpected(
            "output 1 is not the OP_RETURN v2 of the requested commitment",
        ));
    }
    if let Some(change) = tx.output.get(2)
        && &change.script_pubkey != policy_spk
    {
        return Err(unexpected(
            "the change does not return to the policy's script",
        ));
    }
    Ok(())
}

/// Fee and feerate (rounded up) of the transaction once its witness holds `threshold`
/// signatures.
fn fee_and_feerate(
    tx: &Transaction,
    prevouts: &[TxOut],
    policy: &SignerPolicy,
) -> Result<(u64, u64), AnchorRefusal> {
    let spent: u64 = prevouts.iter().map(|p| p.value.to_sat()).sum();
    let created: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let fee = spent
        .checked_sub(created)
        .ok_or_else(|| malformed("outputs exceed the declared prevouts"))?;
    let dummy: Vec<QuorumSignature> = policy
        .keys
        .iter()
        .take(usize::from(policy.threshold))
        .map(|k| (*k, [0u8; 64]))
        .collect();
    let mut signed = tx.clone();
    signed.input[0].witness =
        threshold_spend::multi_a_witness(policy, &dummy).map_err(malformed)?;
    let vsize = signed.vsize().max(1) as u64;
    Ok((fee, fee.div_ceil(vsize)))
}

/// A signer's policy engine and key. Requests are served one at a time: the rule-6 state is
/// updated (and persisted) before a signature leaves.
pub struct AnchorSignerService {
    keypair: Keypair,
    x_only: [u8; 32],
    limits: SignerLimits,
    node: Arc<dyn SignerNode>,
    state_path: Option<PathBuf>,
    state: Mutex<SignerState>,
}

impl AnchorSignerService {
    /// `state_path`: where the rule-6 state lives (loaded now, rewritten atomically after each
    /// signature). `None` keeps it in memory (tests).
    pub fn new(
        key: &TaprootKeypair,
        limits: SignerLimits,
        node: Arc<dyn SignerNode>,
        state_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let secp = Secp256k1::new();
        let keypair = key.to_secp_keypair(&secp).map_err(|e| e.to_string())?;
        let x_only = keypair.x_only_public_key().0.serialize();
        let state = match &state_path {
            Some(p) if p.exists() => {
                let text =
                    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
                serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?
            }
            _ => SignerState::default(),
        };
        Ok(Self {
            keypair,
            x_only,
            limits,
            node,
            state_path,
            state: Mutex::new(state),
        })
    }

    pub fn x_only(&self) -> [u8; 32] {
        self.x_only
    }

    pub fn state(&self) -> SignerState {
        self.state.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn sign(&self, req: &AnchorSignRequest) -> Result<QuorumSignature, AnchorRefusal> {
        self.sign_at(req, now_secs())
    }

    /// [`Self::sign`] at the unix time `now` (seconds).
    pub fn sign_at(
        &self,
        req: &AnchorSignRequest,
        now: u64,
    ) -> Result<QuorumSignature, AnchorRefusal> {
        if req.version != SIGN_REQUEST_VERSION {
            return Err(malformed(format!(
                "request version {}, this signer speaks {SIGN_REQUEST_VERSION}",
                req.version
            )));
        }
        let policy = req.signer_policy()?;
        if !policy.keys.contains(&self.x_only) {
            return Err(AnchorRefusal::KeyNotInPolicy);
        }
        let tx = req.tx()?;
        let prevouts = req.prevouts()?;
        let policy_spk = policy.script_pubkey().map_err(malformed)?;
        // Rule 1: the anchor shape, and nothing else.
        check_shape(&tx, &prevouts, &policy_spk, &req.commitment)?;
        // Rule 2: bounded fee, so nobody drains the script into fees.
        let (fee, feerate) = fee_and_feerate(&tx, &prevouts, &policy)?;
        if fee > self.limits.max_fee_sats {
            return Err(AnchorRefusal::FeeTooHigh {
                fee_sats: fee,
                max_sats: self.limits.max_fee_sats,
            });
        }
        if feerate > self.limits.max_feerate {
            return Err(AnchorRefusal::FeerateTooHigh {
                feerate,
                max: self.limits.max_feerate,
            });
        }
        let mut state = self.state.lock().map_err(|_| AnchorRefusal::Internal {
            detail: "state lock poisoned".into(),
        })?;
        // Rule 6: bounded frequency.
        let height = req.commitment.l2_height;
        let inputs = input_ids(&tx);
        let new_height = match state.last_height {
            Some(last) if height < last => {
                return Err(AnchorRefusal::HeightBelowLast { height, last });
            }
            Some(last) if height == last => {
                let conflicting = inputs.iter().all(|i| state.last_inputs.contains(i));
                let elapsed = now.saturating_sub(state.last_signed_at);
                if !conflicting && elapsed < self.limits.min_resign_secs {
                    return Err(AnchorRefusal::ResignTooSoon {
                        height,
                        elapsed_secs: elapsed,
                        min_secs: self.limits.min_resign_secs,
                    });
                }
                false
            }
            Some(_) => {
                let elapsed = now.saturating_sub(state.last_new_height_at);
                if elapsed < self.limits.min_interval_secs {
                    return Err(AnchorRefusal::TooFrequent {
                        elapsed_secs: elapsed,
                        min_secs: self.limits.min_interval_secs,
                    });
                }
                true
            }
            None => true,
        };
        // Rules 3–5: the own node computes the same commitment, verifies the epoch proof and
        // the ZK state chain, and has this policy's script in force.
        let output_key = policy.output_key().map_err(malformed)?;
        self.node.check(&AnchorCheckRequest {
            commitment: req.commitment.clone(),
            policy_output_key: hex::encode(output_key),
            epoch_proofs_hex: req.epoch_proofs_hex.clone(),
        })?;
        let msg = threshold_spend::leaf_sighash(&tx, 0, &prevouts, &policy).map_err(|e| {
            AnchorRefusal::Internal {
                detail: e.to_string(),
            }
        })?;
        let signature = threshold_spend::sign_leaf(&msg, &policy, &self.keypair).map_err(|e| {
            AnchorRefusal::Internal {
                detail: e.to_string(),
            }
        })?;
        let mut next = state.clone();
        if new_height {
            next.last_new_height_at = now;
            next.last_inputs.clear();
        }
        next.last_height = Some(height);
        next.last_signed_at = now;
        for i in inputs {
            if !next.last_inputs.contains(&i) {
                next.last_inputs.push(i);
            }
        }
        if let Some(path) = &self.state_path {
            write_state(path, &next).map_err(|e| AnchorRefusal::Internal {
                detail: format!("persisting the signer state: {e}"),
            })?;
        }
        *state = next;
        Ok(signature)
    }
}

fn write_state(path: &Path, state: &SignerState) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let text = serde_json::to_string_pretty(state).map_err(std::io::Error::other)?;
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// What a signer answered in a round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerOutcome {
    Signed(QuorumSignature),
    Refused(AnchorRefusal),
    /// Unreachable, bad HTTP status or unreadable answer.
    Failed(String),
}

/// One signer as the Bridge sees it: in process (local key, dev and 1-of-1) or remote.
pub trait AnchorSigner: Send + Sync {
    /// Label for logs and metrics (no secret).
    fn label(&self) -> String;
    fn request(&self, req: &AnchorSignRequest, timeout: Duration) -> SignerOutcome;
}

/// A key held by the Bridge (`--l1-anchor-sk`). It signs whatever the Bridge built: the
/// policy rules protect against a compromised Bridge, which owns this key anyway (D38).
pub struct LocalSigner {
    keypair: TaprootKeypair,
    label: String,
}

impl LocalSigner {
    pub fn new(keypair: TaprootKeypair) -> Result<Self, String> {
        let x = keypair.x_only_public_key().map_err(|e| e.to_string())?;
        Ok(Self {
            label: format!("local:{}", &hex::encode(x.serialize())[..16]),
            keypair,
        })
    }

    pub fn x_only(&self) -> Option<[u8; 32]> {
        self.keypair.x_only_public_key().ok().map(|x| x.serialize())
    }
}

impl AnchorSigner for LocalSigner {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn request(&self, req: &AnchorSignRequest, _timeout: Duration) -> SignerOutcome {
        let run = || -> Result<QuorumSignature, String> {
            let policy = req.signer_policy().map_err(|e| e.to_string())?;
            let tx = req.tx().map_err(|e| e.to_string())?;
            let prevouts = req.prevouts().map_err(|e| e.to_string())?;
            let msg = threshold_spend::leaf_sighash(&tx, 0, &prevouts, &policy)
                .map_err(|e| e.to_string())?;
            let kp = self
                .keypair
                .to_secp_keypair(&Secp256k1::new())
                .map_err(|e| e.to_string())?;
            threshold_spend::sign_leaf(&msg, &policy, &kp).map_err(|e| e.to_string())
        };
        match run() {
            Ok(sig) => SignerOutcome::Signed(sig),
            Err(e) => SignerOutcome::Failed(e),
        }
    }
}

/// A `qtreexo anchor-signer` reached over HTTP(S) (`--l1-anchor-signer`). `https://` URLs
/// verify the server certificate against the public WebPKI roots.
pub struct RemoteSigner {
    url: String,
    token: Option<zeroize::Zeroizing<String>>,
}

impl RemoteSigner {
    pub fn new(url: &str, token: Option<String>) -> Result<Self, String> {
        let url = url.trim_end_matches('/').to_string();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(format!(
                "anchor signer URL {url}: must start with http:// or https://"
            ));
        }
        Ok(Self {
            url,
            token: token.filter(|t| !t.is_empty()).map(zeroize::Zeroizing::new),
        })
    }
}

impl AnchorSigner for RemoteSigner {
    fn label(&self) -> String {
        self.url.clone()
    }

    fn request(&self, req: &AnchorSignRequest, timeout: Duration) -> SignerOutcome {
        let call = match bitreq::post(format!("{}/v1/sign-anchor", self.url))
            .with_timeout(timeout.as_secs().max(1))
            .with_max_body_size(Some(64 * 1024))
            .with_json(req)
        {
            Ok(c) => c,
            Err(e) => return SignerOutcome::Failed(e.to_string()),
        };
        let call = match bearer(self.token.as_deref().map(String::as_str)) {
            Some(auth) => call.with_header("Authorization", auth),
            None => call,
        };
        let resp = match call.send() {
            Ok(r) => r,
            Err(e) => return SignerOutcome::Failed(e.to_string()),
        };
        match resp.status_code {
            200 => {
                let parsed: Result<AnchorSignResponse, _> = serde_json::from_slice(resp.as_bytes());
                let decoded = parsed.ok().and_then(|r| {
                    let key: [u8; 32] = hex::decode(r.key).ok()?.try_into().ok()?;
                    let sig: [u8; 64] = hex::decode(r.signature).ok()?.try_into().ok()?;
                    Some((key, sig))
                });
                match decoded {
                    Some(sig) => SignerOutcome::Signed(sig),
                    None => SignerOutcome::Failed("unreadable signature".into()),
                }
            }
            409 => match serde_json::from_slice(resp.as_bytes()) {
                Ok(refusal) => SignerOutcome::Refused(refusal),
                Err(e) => SignerOutcome::Failed(format!("unreadable refusal: {e}")),
            },
            code => SignerOutcome::Failed(format!("HTTP {code}")),
        }
    }
}

/// Timing of a signing round.
#[derive(Clone, Copy, Debug)]
pub struct RoundTiming {
    pub timeout: Duration,
    pub grace: Duration,
}

impl Default for RoundTiming {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_ROUND_TIMEOUT,
            grace: DEFAULT_SIGNER_GRACE,
        }
    }
}

/// How a signer did in a round, for logs and metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoundResult {
    Ok,
    Refused(AnchorRefusal),
    /// A signature that does not verify, or a key outside the policy or already counted.
    Invalid,
    Unreachable(String),
    Timeout,
}

impl RoundResult {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused(_) => "refused",
            Self::Invalid => "invalid",
            Self::Unreachable(_) => "unreachable",
            Self::Timeout => "timeout",
        }
    }
}

/// Valid signatures of distinct policy keys gathered in a round, and each signer's result
/// (indexed like the signers).
#[derive(Debug, Default)]
pub struct Collected {
    pub signatures: Vec<QuorumSignature>,
    pub results: Vec<Option<RoundResult>>,
}

/// Asks every signer at once (`requests[i]` goes to `signers[i]`), checks each signature
/// against `msg` and the policy, and returns when all answered, when the round times out, or
/// `grace` after the `threshold`-th valid signature. Slow signers keep running detached and
/// their late answers are dropped.
pub fn collect_signatures(
    signers: &[Arc<dyn AnchorSigner>],
    requests: &[Arc<AnchorSignRequest>],
    msg: &Message,
    policy: &SignerPolicy,
    timing: RoundTiming,
) -> Collected {
    let (tx, rx) = mpsc::channel::<(usize, SignerOutcome)>();
    for (i, (signer, req)) in signers.iter().zip(requests).enumerate() {
        let (signer, req, tx) = (signer.clone(), req.clone(), tx.clone());
        let timeout = timing.timeout;
        std::thread::spawn(move || {
            let _ = tx.send((i, signer.request(&req, timeout)));
        });
    }
    drop(tx);
    let threshold = usize::from(policy.threshold);
    let mut out = Collected {
        signatures: Vec::new(),
        results: vec![None; signers.len()],
    };
    let mut deadline = Instant::now() + timing.timeout;
    let mut answered = 0usize;
    while answered < signers.len() {
        let wait = deadline.saturating_duration_since(Instant::now());
        let Ok((i, outcome)) = rx.recv_timeout(wait) else {
            break;
        };
        answered += 1;
        out.results[i] = Some(match outcome {
            SignerOutcome::Signed((key, sig)) => {
                let fresh = policy.keys.contains(&key)
                    && !out.signatures.iter().any(|(k, _)| *k == key)
                    && threshold_spend::verify_leaf_signature(msg, &key, &sig);
                if fresh {
                    out.signatures.push((key, sig));
                    if out.signatures.len() == threshold {
                        deadline = deadline.min(Instant::now() + timing.grace);
                    }
                    RoundResult::Ok
                } else {
                    RoundResult::Invalid
                }
            }
            SignerOutcome::Refused(r) => RoundResult::Refused(r),
            SignerOutcome::Failed(e) => RoundResult::Unreachable(e),
        });
    }
    for r in out.results.iter_mut().filter(|r| r.is_none()) {
        *r = Some(RoundResult::Timeout);
    }
    out
}

/// `k` items of `items` drawn uniformly at random (all of them if `k >= len`): which of the
/// valid signers end up in the witness (D40).
pub fn random_subset<T>(mut items: Vec<T>, k: usize) -> Vec<T> {
    if k >= items.len() {
        return items;
    }
    // Partial Fisher-Yates: the first `k` slots end up a uniform sample.
    for i in 0..k {
        let mut b = [0u8; 8];
        let r = getrandom::fill(&mut b).map_or(0, |()| u64::from_le_bytes(b));
        let j = i + (r % (items.len() - i) as u64) as usize;
        items.swap(i, j);
    }
    items.truncate(k);
    items
}

/// The contiguous chain of epoch proofs starting right after `known` (the first one starts at
/// `known + 1`), at most [`MAX_EPOCH_PROOFS_PER_REQUEST`] long.
pub fn catch_up_chain(proofs: Vec<ZkEpochProof>, known: u64) -> Vec<ZkEpochProof> {
    let mut chain: Vec<ZkEpochProof> = Vec::new();
    let mut next_start = known + 1;
    for p in proofs {
        if chain.len() == MAX_EPOCH_PROOFS_PER_REQUEST {
            break;
        }
        if p.public_inputs.start_height == next_start {
            next_start = p.public_inputs.end_height + 1;
            chain.push(p);
        }
    }
    chain
}

// ---------------------------------------------------------------------------------------------
// The signer's HTTP service.

#[derive(Clone)]
struct SignerHttpState {
    service: Arc<AnchorSignerService>,
    guard: Option<Arc<ApiGuard>>,
    metrics: Arc<QtreexoMetrics>,
    registry: Option<prometheus::Registry>,
}

impl SignerHttpState {
    fn authorized(&self, headers: &HeaderMap) -> bool {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        self.guard.as_ref().is_none_or(|g| g.verify_bearer(auth))
    }

    /// `/health` and `/metrics` answer on loopback, or with the token (PROTOCOL.md §5.6, D40): the
    /// availability of a signer is not published.
    fn private_ok(&self, peer: SocketAddr, headers: &HeaderMap) -> bool {
        peer.ip().is_loopback() || (self.guard.is_some() && self.authorized(headers))
    }
}

fn refusal_response(r: &AnchorRefusal) -> Response {
    (StatusCode::CONFLICT, Json(r)).into_response()
}

async fn sign_anchor(
    State(state): State<SignerHttpState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !state.authorized(&headers) {
        state.metrics.record_signer_request("unauthorized", "");
        return (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response();
    }
    let req: AnchorSignRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            let r = malformed(e);
            state.metrics.record_signer_request("refused", r.code());
            return refusal_response(&r);
        }
    };
    let service = state.service.clone();
    let height = req.commitment.l2_height;
    let res = tokio::task::spawn_blocking(move || service.sign(&req))
        .await
        .unwrap_or_else(|e| {
            Err(AnchorRefusal::Internal {
                detail: e.to_string(),
            })
        });
    match res {
        Ok((key, sig)) => {
            state.metrics.record_signer_request("signed", "");
            tracing::info!(l2_height = height, "signed an anchor");
            Json(AnchorSignResponse {
                key: hex::encode(key),
                signature: hex::encode(sig),
            })
            .into_response()
        }
        Err(r) => {
            state.metrics.record_signer_request("refused", r.code());
            if r.is_alert() {
                tracing::error!(
                    l2_height = height,
                    reason = r.code(),
                    error = %r,
                    "refused an anchor that contradicts the own node: the Bridge is \
                     compromised or the own node lags"
                );
            } else {
                tracing::warn!(l2_height = height, reason = r.code(), error = %r, "refused an anchor");
            }
            refusal_response(&r)
        }
    }
}

async fn signer_health(
    State(state): State<SignerHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !state.private_ok(peer, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let s = state.service.state();
    Json(serde_json::json!({
        "status": "ok",
        "key": hex::encode(state.service.x_only()),
        "last_signed_height": s.last_height,
    }))
    .into_response()
}

async fn signer_metrics(
    State(state): State<SignerHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !state.private_ok(peer, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match &state.registry {
        Some(r) => prometheus_http_response(r),
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// The signer's routes: `POST /v1/sign-anchor` (Bearer when a token is set), and `/health` and
/// `/metrics` on loopback or with the token.
pub fn signer_router(
    service: Arc<AnchorSignerService>,
    token: Option<&str>,
    metrics: Arc<QtreexoMetrics>,
    registry: Option<prometheus::Registry>,
) -> Router {
    let guard = token
        .filter(|t| !t.is_empty())
        .map(|t| Arc::new(ApiGuard::new(Some(t), 0, 0)));
    Router::new()
        .route("/v1/sign-anchor", post(sign_anchor))
        .route("/health", get(signer_health))
        .route("/metrics", get(signer_metrics))
        .layer(DefaultBodyLimit::max(MAX_SIGN_REQUEST_BYTES))
        .with_state(SignerHttpState {
            service,
            guard,
            metrics,
            registry,
        })
}

/// Loads a PEM certificate chain and private key into a rustls server config (aws-lc-rs provider with the hybrid X25519MLKEM768 key exchange,
/// TLS 1.2/1.3, HTTP/1.1).
pub fn load_tls_config(cert: &Path, key: &Path) -> Result<rustls::ServerConfig, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Serves `router` on `listener`, over TLS when `tls` is set, until `shutdown` resolves.
pub async fn serve_signer(
    listener: tokio::net::TcpListener,
    router: Router,
    tls: Option<rustls::ServerConfig>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let Some(tls) = tls else {
        return axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await;
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    continue;
                }
            },
        };
        let acceptor = acceptor.clone();
        let svc = router.clone().layer(axum::Extension(ConnectInfo(peer)));
        tokio::spawn(async move {
            let stream =
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
            let io = hyper_util::rt::TokioIo::new(stream);
            let hyper_svc = hyper_util::service::TowerToHyperService::new(svc);
            let _ =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(io, hyper_svc)
                    .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_round_trip_as_tagged_json() {
        let r = AnchorRefusal::ZkStateGap { known_height: 64 };
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, r#"{"reason":"zk_state_gap","known_height":64}"#);
        assert_eq!(serde_json::from_str::<AnchorRefusal>(&json).unwrap(), r);
        let r = AnchorRefusal::BlockHashMismatch;
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"reason":"block_hash_mismatch"}"#
        );
        assert!(r.is_alert());
        assert!(!AnchorRefusal::NodeNotLive.is_alert());
    }

    struct AnyNode;

    impl SignerNode for AnyNode {
        fn check(&self, _: &AnchorCheckRequest) -> Result<(), AnchorRefusal> {
            Ok(())
        }
    }

    #[test]
    fn health_and_metrics_stay_private_off_loopback() {
        let key = TaprootKeypair::from_bytes(&[1; 32]).unwrap();
        let service = Arc::new(
            AnchorSignerService::new(&key, SignerLimits::default(), Arc::new(AnyNode), None)
                .unwrap(),
        );
        let state = |token: Option<&str>| SignerHttpState {
            service: service.clone(),
            guard: token.map(|t| Arc::new(ApiGuard::new(Some(t), 0, 0))),
            metrics: Arc::new(QtreexoMetrics::from_global()),
            registry: None,
        };
        let loopback: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let remote: SocketAddr = "10.0.0.7:5000".parse().unwrap();
        let mut with_token = HeaderMap::new();
        with_token.insert(header::AUTHORIZATION, "Bearer s3cret".parse().unwrap());
        let mut wrong = HeaderMap::new();
        wrong.insert(header::AUTHORIZATION, "Bearer nope".parse().unwrap());
        let guarded = state(Some("s3cret"));
        assert!(guarded.private_ok(loopback, &HeaderMap::new()));
        assert!(guarded.private_ok(remote, &with_token));
        assert!(!guarded.private_ok(remote, &HeaderMap::new()));
        assert!(!guarded.private_ok(remote, &wrong));
        // Without a token there is nothing to prove: only loopback sees it.
        let open = state(None);
        assert!(open.private_ok(loopback, &HeaderMap::new()));
        assert!(!open.private_ok(remote, &with_token));
    }
}
