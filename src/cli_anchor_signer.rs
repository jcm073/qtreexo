//! `qtreexo anchor-signer`: a remote anchor signer next to a full node of its own operator
//! (R8b, PROTOCOL.md §5.2).

use blockchain::adapters::anchor_signer::{
    AnchorSignerService, HttpSignerNode, SignerLimits, load_tls_config, serve_signer, signer_router,
};
use blockchain::adapters::bitcoin_taproot::TaprootKeypair;
use blockchain::adapters::observability::{TelemetryConfig, init_telemetry};
use clap::Args;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Args)]
pub struct AnchorSignerArgs {
    /// File holding this signer's 32-byte secp256k1 secret key (hex), one key of the anchor
    /// signer policy. Also `QTREEXO_ANCHOR_SIGNER_SK` (the key itself)
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// REST URL of this operator's own full node (`http://...`): the only source of truth for
    /// what may be anchored. The signer never trusts the Bridge's content
    #[arg(long, env = "QTREEXO_ANCHOR_SIGNER_NODE_URL")]
    node_url: String,
    /// File holding the API token of the own node, when it requires one. Also
    /// `QTREEXO_ANCHOR_SIGNER_NODE_TOKEN`
    #[arg(long)]
    node_token_file: Option<PathBuf>,
    /// Listen address for the Bridge's requests
    #[arg(
        long,
        env = "QTREEXO_ANCHOR_SIGNER_LISTEN",
        default_value = "127.0.0.1:7400"
    )]
    listen: SocketAddr,
    /// File holding the Bearer token the Bridge must present (recommended). Also
    /// `QTREEXO_ANCHOR_SIGNER_TOKEN`
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// PEM certificate chain for native TLS (with `--tls-key`). Recommended in production;
    /// the Bridge checks it against the public WebPKI roots
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// PEM private key of `--tls-cert`
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Highest fee (sats) of an anchor this signer signs
    #[arg(
        long,
        env = "QTREEXO_ANCHOR_SIGNER_MAX_FEE_SATS",
        default_value_t = 5_000
    )]
    max_fee_sats: u64,
    /// Highest feerate (sat/vB) of an anchor this signer signs
    #[arg(long, env = "QTREEXO_ANCHOR_SIGNER_MAX_FEERATE", default_value_t = 50)]
    max_feerate: u64,
    /// Seconds before re-signing an already signed height spending another output (RBF, or a
    /// re-anchor after a reorg of a recovery)
    #[arg(
        long,
        env = "QTREEXO_ANCHOR_SIGNER_MIN_RESIGN_SECS",
        default_value_t = 600
    )]
    min_resign_secs: u64,
    /// At most one new height every this many seconds
    #[arg(
        long,
        env = "QTREEXO_ANCHOR_SIGNER_MIN_INTERVAL_SECS",
        default_value_t = 60
    )]
    min_interval_secs: u64,
    /// Where the last signed height is kept (rule 6); default `<key-file>.state.json`, or
    /// `anchor-signer.state.json` when the key comes from the environment
    #[arg(long, env = "QTREEXO_ANCHOR_SIGNER_STATE_FILE")]
    state_file: Option<PathBuf>,
}

fn secret_from(
    file: Option<&PathBuf>,
    env: &str,
    what: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(path) = file {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(Some(text.trim().to_string()));
    }
    match std::env::var(env) {
        Ok(v) if !v.trim().is_empty() => Ok(Some(v.trim().to_string())),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(format!("{what} ({env}): {e}").into()),
    }
}

pub async fn run_anchor_signer(
    args: AnchorSignerArgs,
    chain_id: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut telemetry_cfg = TelemetryConfig::default_with_mode("anchor-signer", chain_id);
    telemetry_cfg.service_name = "qtreexo-anchor-signer".into();
    telemetry_cfg.enable_prometheus = true;
    let telemetry = init_telemetry(telemetry_cfg)?;

    let secret = secret_from(
        args.key_file.as_ref(),
        "QTREEXO_ANCHOR_SIGNER_SK",
        "signer key",
    )?
    .ok_or("--key-file or QTREEXO_ANCHOR_SIGNER_SK is required")?;
    let key = TaprootKeypair::from_hex(&secret)?;
    drop(zeroize::Zeroizing::new(secret));
    let node_token = secret_from(
        args.node_token_file.as_ref(),
        "QTREEXO_ANCHOR_SIGNER_NODE_TOKEN",
        "node token",
    )?;
    let token = secret_from(
        args.token_file.as_ref(),
        "QTREEXO_ANCHOR_SIGNER_TOKEN",
        "signer token",
    )?;
    let state_file = args.state_file.unwrap_or_else(|| match &args.key_file {
        Some(k) => k.with_extension("state.json"),
        None => PathBuf::from("anchor-signer.state.json"),
    });
    let limits = SignerLimits {
        max_fee_sats: args.max_fee_sats,
        max_feerate: args.max_feerate,
        min_resign_secs: args.min_resign_secs,
        min_interval_secs: args.min_interval_secs,
    };
    let node = Arc::new(HttpSignerNode::new(&args.node_url, node_token));
    let service = Arc::new(AnchorSignerService::new(
        &key,
        limits,
        node,
        Some(state_file.clone()),
    )?);
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(c), Some(k)) => Some(load_tls_config(c, k)?),
        _ => None,
    };
    if token.is_none() {
        tracing::warn!(
            "no --token-file: anyone reaching this port can ask for signatures (the policy \
             still decides, but rule 6 is the only limit on fee spending)"
        );
    }
    let router = signer_router(
        service.clone(),
        token.as_deref(),
        telemetry.metrics.clone(),
        telemetry.prometheus_registry.clone(),
    );
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(
        key = %hex::encode(service.x_only()),
        listen = %listener.local_addr()?,
        node = %args.node_url,
        tls = tls.is_some(),
        state_file = %state_file.display(),
        max_fee_sats = limits.max_fee_sats,
        max_feerate = limits.max_feerate,
        "anchor signer ready"
    );
    serve_signer(listener, router, tls, async {
        let _ = crate::wait_for_shutdown_signal().await;
    })
    .await?;
    tracing::info!("anchor signer stopped");
    telemetry.shutdown();
    Ok(())
}
