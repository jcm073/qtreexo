//! `qtreexo anchoring ...`: anchoring status, anchor-key recovery (R7) and anchor drills.

use crate::{RpcTarget, http_call, read_text, secret32};
use blockchain::adapters::anchor_recovery_tx::{
    RecoveryPackage, RecoveryPlan, build_recovery_package,
};
use blockchain::adapters::bitcoin_taproot::{BitcoinNetwork, L1FundingUtxo, TaprootKeypair};
use blockchain::adapters::genesis_file::load_genesis_file;
use blockchain::adapters::l1_settlement::{
    BitcoinEsploraSettlement, EsploraConfig, scan_authorized_anchors,
};
use blockchain::adapters::node_actor::AnchoringStatus;
use blockchain::domain::anchor::{KeyEpochs, RecoveryParams};
use blockchain::domain::anchor_recovery::p2tr_script;
use blockchain::domain::genesis::Genesis;
use blockchain::domain::l1::L2AnchorCommitment;
use blockchain::ports::settlement::L1Settlement;
use clap::Subcommand;
use std::path::PathBuf;
use std::str::FromStr;

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum AnchoringCommand {
    /// Print the anchoring rules a node enforces: anchor and recovery keys, applied
    /// recoveries, quarantined anchors and an anchor above the tip (a misused anchor key)
    Status {
        #[command(flatten)]
        rpc: RpcTarget,
    },
    /// Replace the anchor keys through a recovery transaction on Bitcoin (m-of-n quorum)
    Recover {
        #[command(subcommand)]
        command: RecoverCommand,
    },
    /// Drill: publish an anchor for an arbitrary (height, hash) with the given anchor key. On
    /// a test network this simulates a leaked anchor key; never use it on a real network
    PublishRaw {
        #[arg(long)]
        genesis: PathBuf,
        /// Esplora HTTP API URL (defaults to the genesis network's public Esplora)
        #[arg(long)]
        esplora_url: Option<String>,
        /// Anchor key (hex secret) that signs the anchor
        #[arg(long, env = "QTREEXO_L1_ANCHOR_SK", hide_env_values = true)]
        l1_anchor_sk: String,
        #[arg(long)]
        l2_height: u64,
        /// Block hash (hex) the anchor commits to
        #[arg(long)]
        l2_block_hash: String,
    },
}

#[derive(Subcommand)]
pub enum RecoverCommand {
    /// Write an unsigned recovery package spending the recovery output on Bitcoin
    Build {
        #[arg(long)]
        genesis: PathBuf,
        /// Esplora HTTP API URL (defaults to the genesis network's public Esplora)
        #[arg(long)]
        esplora_url: Option<String>,
        /// x-only keys (hex) of the recovery script in force (default: the genesis quorum;
        /// after a recovery, the quorum it installed). Repeatable, in script order
        #[arg(long = "recovery-key")]
        recovery_keys: Vec<String>,
        #[arg(long)]
        recovery_threshold: Option<u8>,
        /// x-only anchor key (hex) to install. Repeatable (1..=3)
        #[arg(long = "new-anchor-key", required = true)]
        new_anchor_keys: Vec<String>,
        /// x-only keys (hex) of the next recovery script (default: the same quorum)
        #[arg(long = "next-recovery-key")]
        next_recovery_keys: Vec<String>,
        #[arg(long)]
        next_recovery_threshold: Option<u8>,
        /// Void the anchors of the replaced keys from this Bitcoin height on (`0`: planned
        /// rotation, nothing revoked). At most `max_revoke_l1_blocks` below the recovery
        #[arg(long, default_value_t = 0)]
        revoke_from_l1: u32,
        /// Value of each new anchor key output (funds its first anchors)
        #[arg(long, default_value_t = 20_000)]
        anchor_output_sats: u64,
        #[arg(long, default_value_t = 2_000)]
        fee_sats: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Add this recovery key's signature to a package
    Sign {
        /// Package file (`-` = stdin)
        #[arg(long)]
        package: PathBuf,
        /// Secret key (hex) of one recovery key
        #[arg(long, env = "QTREEXO_RECOVERY_SK", hide_env_values = true)]
        recovery_sk: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Assemble the signed transaction (threshold reached); print it or broadcast it
    Finalize {
        /// Package file (`-` = stdin)
        #[arg(long)]
        package: PathBuf,
        /// Broadcast through this Esplora instead of printing the raw transaction
        #[arg(long)]
        broadcast_esplora_url: Option<String>,
    },
}

fn parse_x_only(values: &[String], flag: &str) -> CliResult<Vec<[u8; 32]>> {
    values
        .iter()
        .map(|v| {
            let raw = hex::decode(v.trim()).map_err(|_| format!("{flag}: not hex"))?;
            let key: [u8; 32] = raw
                .try_into()
                .map_err(|_| format!("{flag}: an x-only key has 32 bytes"))?;
            bitcoin::secp256k1::XOnlyPublicKey::from_slice(&key)
                .map_err(|_| format!("{flag}: invalid x-only key"))?;
            Ok(key)
        })
        .collect()
}

fn esplora_url(genesis: &Genesis, url: Option<String>) -> CliResult<(BitcoinNetwork, String)> {
    let network = BitcoinNetwork::from_str(&genesis.btc_network)?;
    let url = url.unwrap_or_else(|| network.default_esplora_url().to_string());
    Ok((network, url))
}

fn read_package(path: &PathBuf) -> CliResult<RecoveryPackage> {
    let pkg: RecoveryPackage = serde_json::from_str(&read_text(path)?)?;
    pkg.check()?;
    Ok(pkg)
}

fn write_package(pkg: &RecoveryPackage, out: Option<&PathBuf>) -> CliResult<()> {
    let text = serde_json::to_string_pretty(pkg)?;
    match out {
        Some(p) if p.as_os_str() != "-" => std::fs::write(p, format!("{text}\n"))?,
        _ => println!("{text}"),
    }
    Ok(())
}

pub fn run_anchoring_command(cmd: AnchoringCommand) -> CliResult<()> {
    match cmd {
        AnchoringCommand::Status { rpc } => {
            let url = format!("{}/anchoring", rpc.rpc_url.trim_end_matches('/'));
            let (code, body) = http_call("GET", &url, rpc.api_token.as_deref(), None)?;
            if code != 200 {
                return Err(format!("GET {url}: HTTP {code}: {body}").into());
            }
            let status: AnchoringStatus = serde_json::from_str(&body)?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            if let Some(a) = &status.anchor_ahead_of_tip {
                eprintln!(
                    "WARNING: authorized anchor of L2 height {} (Bitcoin {} at {}) is above the \
                     tip: an anchor key was misused. Recover the anchor keys with \
                     --revoke-from-l1 <= {}",
                    a.l2_height, a.l1_txid, a.l1_height, a.l1_height
                );
            }
        }
        AnchoringCommand::Recover { command } => run_recover_command(command)?,
        AnchoringCommand::PublishRaw {
            genesis,
            esplora_url: url,
            l1_anchor_sk,
            l2_height,
            l2_block_hash,
        } => {
            let genesis = load_genesis_file(&genesis)?;
            let (network, url) = esplora_url(&genesis, url)?;
            let mut cfg = EsploraConfig::new(url, network, genesis.chain_id);
            cfg.anchor_keypairs = vec![TaprootKeypair::from_hex(l1_anchor_sk.trim())?];
            // No anchoring rules set: the given key signs, whatever the set in force.
            let settlement = BitcoinEsploraSettlement::new(cfg)?;
            let record = settlement.publish_anchor_commitment(&L2AnchorCommitment {
                chain_id: genesis.chain_id,
                l2_height,
                l2_block_hash: crate::parse_hash32(&l2_block_hash, "--l2-block-hash")?,
                utreexo_root_hash: [0; 32],
                pegout_merkle_root: [0; 32],
                zk_anchor: None,
            })?;
            println!("{}", serde_json::to_string_pretty(&record)?);
        }
    }
    Ok(())
}

fn run_recover_command(cmd: RecoverCommand) -> CliResult<()> {
    match cmd {
        RecoverCommand::Build {
            genesis,
            esplora_url: url,
            recovery_keys,
            recovery_threshold,
            new_anchor_keys,
            next_recovery_keys,
            next_recovery_threshold,
            revoke_from_l1,
            anchor_output_sats,
            fee_sats,
            out,
        } => {
            let genesis = load_genesis_file(&genesis)?;
            let base = genesis
                .anchoring
                .recovery
                .clone()
                .ok_or("this network has no recovery quorum (anchoring not enforced)")?;
            let current = if recovery_keys.is_empty() {
                base.clone()
            } else {
                let keys = parse_x_only(&recovery_keys, "--recovery-key")?;
                RecoveryParams {
                    threshold: recovery_threshold
                        .ok_or("--recovery-threshold is required with --recovery-key")?,
                    keys,
                    max_revoke_l1_blocks: base.max_revoke_l1_blocks,
                }
            };
            current.validate()?;
            let (next_keys, next_threshold) = if next_recovery_keys.is_empty() {
                (current.keys.clone(), current.threshold)
            } else {
                let keys = parse_x_only(&next_recovery_keys, "--next-recovery-key")?;
                let t = next_recovery_threshold
                    .ok_or("--next-recovery-threshold is required with --next-recovery-key")?;
                (keys, t)
            };
            RecoveryParams {
                keys: next_keys.clone(),
                threshold: next_threshold,
                max_revoke_l1_blocks: base.max_revoke_l1_blocks,
            }
            .validate()?;
            let new_anchor_keys = parse_x_only(&new_anchor_keys, "--new-anchor-key")?;

            // The recovery script in force must be the one being spent (a stale quorum
            // would build a transaction nobody honours).
            let (network, url) = esplora_url(&genesis, url)?;
            let history =
                scan_authorized_anchors(&url, network, genesis.chain_id, &genesis.anchoring)?;
            let epochs =
                KeyEpochs::from_genesis(&genesis.anchoring)?.with_recoveries(&history.recoveries);
            let current_key = current.output_key()?;
            if epochs.current_recovery_key() != Some(current_key) {
                return Err(format!(
                    "the recovery script in force is {} ({} recoveries applied), not the one of \
                     the given quorum ({}); pass the quorum installed by the last recovery \
                     with --recovery-key/--recovery-threshold",
                    epochs
                        .current_recovery_key()
                        .map(hex::encode)
                        .unwrap_or_default(),
                    epochs.applied().len(),
                    hex::encode(current_key)
                )
                .into());
            }
            let client = esplora_client::Builder::new(&url).build_blocking();
            if revoke_from_l1 != 0 {
                let tip = u64::from(client.get_height()?);
                let earliest_mined = tip + 1;
                if u64::from(revoke_from_l1) > earliest_mined
                    || earliest_mined - u64::from(revoke_from_l1) >= base.max_revoke_l1_blocks
                {
                    return Err(format!(
                        "--revoke-from-l1 {revoke_from_l1} must be within the last {} Bitcoin \
                         blocks of the recovery (tip {tip})",
                        base.max_revoke_l1_blocks
                    )
                    .into());
                }
            }
            let script = p2tr_script(&current_key);
            let address = bitcoin::Address::from_script(&script, network.to_bitcoin_network())?;
            let utxo = client
                .get_address_utxos(&address)?
                .into_iter()
                .filter(|u| u.status.confirmed)
                .max_by_key(|u| u.value)
                .ok_or_else(|| {
                    format!("no confirmed output at the recovery address {address}; fund it first")
                })?;
            let pkg = build_recovery_package(&RecoveryPlan {
                chain_id: genesis.chain_id,
                btc_network: genesis.btc_network.clone(),
                current: &current,
                utxo: L1FundingUtxo {
                    txid: utxo.txid,
                    vout: utxo.vout,
                    value_sats: utxo.value.to_sat(),
                    script_pubkey: script,
                },
                new_anchor_keys: &new_anchor_keys,
                anchor_output_sats,
                next_keys: &next_keys,
                next_threshold,
                revoke_from_l1,
                fee_sats,
            })?;
            eprintln!(
                "recovery package: spends {}:{} ({} sats) at {address}; needs {} of {} \
                 signatures",
                utxo.txid,
                utxo.vout,
                utxo.value.to_sat(),
                current.threshold,
                current.keys.len()
            );
            write_package(&pkg, out.as_ref())?;
        }
        RecoverCommand::Sign {
            package,
            recovery_sk,
            out,
        } => {
            let mut pkg = read_package(&package)?;
            let secret = zeroize::Zeroizing::new(secret32(&recovery_sk, "--recovery-sk")?);
            let key = pkg.sign(&secret)?;
            eprintln!(
                "signed by {key}; {} of {} signatures",
                pkg.valid_signers()?.len(),
                pkg.recovery_threshold
            );
            write_package(&pkg, out.as_ref().or(Some(&package)))?;
        }
        RecoverCommand::Finalize {
            package,
            broadcast_esplora_url,
        } => {
            let pkg = read_package(&package)?;
            let tx = pkg.finalize()?;
            match broadcast_esplora_url {
                Some(url) => {
                    let client = esplora_client::Builder::new(&url).build_blocking();
                    client.broadcast(&tx)?;
                    println!("{}", tx.compute_txid());
                }
                None => println!("{}", bitcoin::consensus::encode::serialize_hex(&tx)),
            }
        }
    }
    Ok(())
}
