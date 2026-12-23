//! `qtreexo anchoring ...`: anchoring status, anchor signer recovery (R7, R8) and anchor drills.

use crate::{RpcTarget, http_call, read_text, secret32};
use bitcoin::hashes::Hash;
use blockchain::adapters::anchor_recovery_tx::{
    RecoveryPackage, RecoveryPlan, build_recovery_package,
};
use blockchain::adapters::anchor_signer::{
    AnchorSignRequest, AnchorSigner, RemoteSigner, SignerOutcome,
};
use blockchain::adapters::bitcoin_taproot::{
    BitcoinNetwork, L1FundingUtxo, L1OutputMode, TaprootKeypair, build_unsigned_anchor_tx,
    sign_anchor_tx,
};
use blockchain::adapters::checkpoint_file::load_checkpoints_file;
use blockchain::adapters::genesis_file::load_genesis_file;
use blockchain::adapters::l1_settlement::scan_authorized_anchors;
use blockchain::adapters::node_actor::AnchoringStatus;
use blockchain::adapters::threshold_spend::multi_a_witness;
use blockchain::domain::anchor::{AnchoringRules, RecoveryParams, SignerPolicy};
use blockchain::domain::anchor_recovery::p2tr_script;
use blockchain::domain::genesis::Genesis;
use blockchain::domain::l1::{L1AnchorRecord, L2AnchorCommitment};
use clap::Subcommand;
use std::path::PathBuf;
use std::str::FromStr;

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum AnchoringCommand {
    /// Print the anchoring rules a node enforces: anchor signer policies and recovery script,
    /// applied recoveries, quarantined anchors and an anchor above the tip (misused keys)
    Status {
        #[command(flatten)]
        rpc: RpcTarget,
    },
    /// Print the P2TR address of a signer policy (`multi_a` script under the NUMS key): the
    /// output the anchor signers fund and every anchor spends
    Address {
        /// Signer policy `<threshold>:<x-only>,...`
        #[arg(long)]
        policy: SignerPolicy,
        /// Bitcoin L1 network (`mainnet|testnet|testnet4|signet|regtest`)
        #[arg(long, default_value = "signet")]
        btc_network: String,
    },
    /// Replace the anchor signers through a recovery transaction on Bitcoin (m-of-n quorum)
    Recover {
        #[command(subcommand)]
        command: RecoverCommand,
    },
    /// Drill: publish an anchor for an arbitrary (height, hash) signed by the given signer
    /// keys. On a test network this simulates leaked signer keys; with fewer keys than the
    /// threshold the transaction is built anyway and Bitcoin rejects it. Never use it on a real
    /// network
    PublishRaw {
        #[arg(long)]
        genesis: PathBuf,
        /// Esplora HTTP API URL (defaults to the genesis network's public Esplora)
        #[arg(long)]
        esplora_url: Option<String>,
        /// Signer keys (hex secrets) that sign the anchor (repeatable or comma-separated)
        #[arg(
            long,
            env = "QTREEXO_L1_ANCHOR_SK",
            hide_env_values = true,
            value_delimiter = ',',
            required = true
        )]
        l1_anchor_sk: Vec<String>,
        /// Signer policy `<threshold>:<x-only>,...` whose output the anchor spends (default:
        /// the genesis one)
        #[arg(long)]
        policy: Option<String>,
        #[arg(long, default_value_t = 1_000)]
        fee_sats: u64,
        #[arg(long)]
        l2_height: u64,
        /// Block hash (hex) the anchor commits to
        #[arg(long)]
        l2_block_hash: String,
    },
    /// Drill: act as a compromised Bridge and ask the remote anchor signers (R8b) to sign an
    /// anchor whose commitment is random, spending a made-up output of the policy. Every
    /// signer must refuse it after asking its own node; the command fails if any signs or if
    /// none answers.
    /// Nothing is broadcast. Pass `--chain-id` for a non-default chain
    SignerDrill {
        /// Anchor signer URL (repeatable or comma-separated)
        #[arg(long, value_delimiter = ',', required = true)]
        signer: Vec<String>,
        /// Bearer token: one shared by all signers or one per `--signer`, in order
        #[arg(long, value_delimiter = ',')]
        signer_token: Vec<String>,
        /// Signer policy `<threshold>:<x-only>,...` the drill anchor spends
        #[arg(long)]
        policy: SignerPolicy,
        /// L2 height of the drill anchor (a height above the tip is refused as
        /// `height_above_tip`; one at or below it as `block_hash_mismatch`)
        #[arg(long)]
        l2_height: u64,
        #[arg(long, default_value_t = 10_000)]
        timeout_ms: u64,
    },
}

#[derive(Subcommand)]
pub enum RecoverCommand {
    /// Write an unsigned recovery package spending the recovery output on Bitcoin
    Build {
        #[arg(long)]
        genesis: PathBuf,
        /// `checkpoints.json` of the release in force (its anchoring amendments change the
        /// recovery quorum)
        #[arg(long)]
        checkpoints_file: Option<PathBuf>,
        /// Esplora HTTP API URL (defaults to the genesis network's public Esplora)
        #[arg(long)]
        esplora_url: Option<String>,
        /// x-only keys (hex) of the recovery script in force (default: the quorum of the
        /// latest amendment, else of the genesis; after a recovery, pass the quorum it
        /// installed). Repeatable, in script order
        #[arg(long = "recovery-key")]
        recovery_keys: Vec<String>,
        #[arg(long)]
        recovery_threshold: Option<u8>,
        /// Anchor signer policy `<threshold>:<x-only>,<x-only>,...` to install. Repeatable
        /// (1..=3); each one gets an output funding its first anchors
        #[arg(long = "new-anchor-signers", required = true)]
        new_anchor_signers: Vec<String>,
        /// x-only keys (hex) of the next recovery script (default: the same quorum)
        #[arg(long = "next-recovery-key")]
        next_recovery_keys: Vec<String>,
        #[arg(long)]
        next_recovery_threshold: Option<u8>,
        /// Void the anchors of the replaced signers from this Bitcoin height on (`0`: planned
        /// rotation, nothing revoked). At most `max_revoke_l1_blocks` below the recovery
        #[arg(long, default_value_t = 0)]
        revoke_from_l1: u32,
        /// Value of each new anchor signer output (funds its first anchors)
        #[arg(long, default_value_t = 20_000)]
        anchor_output_sats: u64,
        #[arg(long, default_value_t = 2_000)]
        fee_sats: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Review a package offline: what it spends, which anchor signers and next quorum it
    /// installs, what it revokes, the fee and the signatures so far
    Show {
        /// Package file (`-` = stdin)
        #[arg(long)]
        package: PathBuf,
        /// The package must belong to this network and spend its recovery quorum (the
        /// genesis one, an amended one, or one given with --recovery-key)
        #[arg(long)]
        genesis: PathBuf,
        #[arg(long)]
        checkpoints_file: Option<PathBuf>,
        /// x-only keys (hex) of a quorum installed by a recovery. Repeatable, in script order
        #[arg(long = "recovery-key")]
        recovery_keys: Vec<String>,
        #[arg(long)]
        recovery_threshold: Option<u8>,
        /// Print the review as JSON
        #[arg(long)]
        json: bool,
    },
    /// Add this recovery key's signature to a package (prints its review first)
    Sign {
        /// Package file (`-` = stdin)
        #[arg(long)]
        package: PathBuf,
        /// Secret key (hex) of one recovery key
        #[arg(long, env = "QTREEXO_RECOVERY_SK", hide_env_values = true)]
        recovery_sk: String,
        /// Refuse to sign unless the package installs exactly these anchor signer policies
        /// `<threshold>:<x-only>,...` (repeatable): protects against a coordinator swapping a
        /// key, the key order or the threshold
        #[arg(long = "expect-new-anchor-signers")]
        expect_new_anchor_signers: Vec<String>,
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

fn parse_policies(values: &[String], flag: &str) -> CliResult<Vec<SignerPolicy>> {
    values
        .iter()
        .map(|v| {
            v.parse::<SignerPolicy>()
                .map_err(|e| format!("{flag}: {e}").into())
        })
        .collect()
}

fn esplora_url(genesis: &Genesis, url: Option<String>) -> CliResult<(BitcoinNetwork, String)> {
    let network = BitcoinNetwork::from_str(&genesis.btc_network)?;
    let url = url.unwrap_or_else(|| network.default_esplora_url().to_string());
    Ok((network, url))
}

/// Anchoring rules of `genesis` plus the amendments of an optional release file.
pub fn anchoring_rules(
    genesis: &Genesis,
    checkpoints_file: Option<&PathBuf>,
) -> CliResult<AnchoringRules> {
    let mut rules = AnchoringRules::from(genesis.anchoring.clone());
    if let Some(path) = checkpoints_file {
        rules.amendments = load_checkpoints_file(path, &genesis.genesis_hash()?)?.amendments;
        rules.key_epochs()?;
    }
    Ok(rules)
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

pub fn run_anchoring_command(cmd: AnchoringCommand, chain_id: u32) -> CliResult<()> {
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
                     tip: anchor signer keys were misused. Recover the anchor signers with \
                     --revoke-from-l1 <= {}",
                    a.l2_height, a.l1_txid, a.l1_height, a.l1_height
                );
            }
        }
        AnchoringCommand::Address {
            policy,
            btc_network,
        } => {
            let network = BitcoinNetwork::from_str(&btc_network)?;
            let address = bitcoin::Address::from_script(
                &policy.script_pubkey()?,
                network.to_bitcoin_network(),
            )?;
            println!("{address}");
        }
        AnchoringCommand::Recover { command } => run_recover_command(command)?,
        AnchoringCommand::PublishRaw {
            genesis,
            esplora_url: url,
            l1_anchor_sk,
            policy,
            fee_sats,
            l2_height,
            l2_block_hash,
        } => {
            let genesis = load_genesis_file(&genesis)?;
            let (network, url) = esplora_url(&genesis, url)?;
            let policy = match policy {
                Some(p) => p
                    .parse::<SignerPolicy>()
                    .map_err(|e| format!("--policy: {e}"))?,
                None => genesis
                    .anchoring
                    .signers
                    .clone()
                    .ok_or("this genesis has no anchor signers: pass --policy")?,
            };
            let keypairs = l1_anchor_sk
                .iter()
                .map(|k| TaprootKeypair::from_hex(k.trim()))
                .collect::<Result<Vec<_>, _>>()?;
            let signers: Vec<&TaprootKeypair> = keypairs.iter().collect();
            let commitment = L2AnchorCommitment {
                chain_id: genesis.chain_id,
                l2_height,
                l2_block_hash: crate::parse_hash32(&l2_block_hash, "--l2-block-hash")?,
                utreexo_root_hash: [0; 32],
                pegout_merkle_root: [0; 32],
                zk_anchor: None,
            };
            let script = policy.script_pubkey()?;
            let address = bitcoin::Address::from_script(&script, network.to_bitcoin_network())?;
            let client = esplora_client::Builder::new(&url).build_blocking();
            let utxo = client
                .get_address_utxos(&address)?
                .into_iter()
                .filter(|u| u.status.confirmed)
                .max_by_key(|u| u.value)
                .ok_or_else(|| format!("no confirmed output at the signers' address {address}"))?;
            let funding = L1FundingUtxo {
                txid: utxo.txid,
                vout: utxo.vout,
                value_sats: utxo.value.to_sat(),
                script_pubkey: script,
            };
            let (mut tx, anchor_spk, signatures) = sign_anchor_tx(
                L1OutputMode::TaprootP2tr,
                &policy,
                &signers,
                &funding,
                &commitment,
                fee_sats,
            )?;
            let used = &signatures[..signatures.len().min(usize::from(policy.threshold))];
            if used.len() < usize::from(policy.threshold) {
                eprintln!(
                    "drill: {} of {} signatures; Bitcoin must reject this anchor",
                    used.len(),
                    policy.threshold
                );
            }
            tx.input[0].witness = multi_a_witness(&policy, used)?;
            let txid = client.broadcast(&tx)?;
            let record = L1AnchorRecord {
                commitment,
                bitcoin_txid: txid.to_byte_array(),
                bitcoin_txid_display: txid.to_string(),
                taproot_script_pubkey_hex: hex::encode(anchor_spk.as_bytes()),
                broadcast: true,
            };
            println!("{}", serde_json::to_string_pretty(&record)?);
        }
        AnchoringCommand::SignerDrill {
            signer,
            signer_token,
            policy,
            l2_height,
            timeout_ms,
        } => signer_drill(
            chain_id,
            &signer,
            &signer_token,
            &policy,
            l2_height,
            std::time::Duration::from_millis(timeout_ms),
        )?,
    }
    Ok(())
}

fn random32() -> CliResult<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("rng: {e}"))?;
    Ok(b)
}

/// A poisoned anchor request sent to every signer at once; prints one line per signer
/// (`<url>: signed|refused: <reason>|failed: <detail>`) and fails if any signed.
fn signer_drill(
    chain_id: u32,
    urls: &[String],
    tokens: &[String],
    policy: &SignerPolicy,
    l2_height: u64,
    timeout: std::time::Duration,
) -> CliResult<()> {
    let tokens: Vec<Option<String>> = match tokens.len() {
        0 => vec![None; urls.len()],
        1 => vec![Some(tokens[0].clone()); urls.len()],
        n if n == urls.len() => tokens.iter().cloned().map(Some).collect(),
        n => {
            return Err(format!(
                "--signer-token: {n} tokens for {} signers (pass one shared token or one per signer)",
                urls.len()
            )
            .into());
        }
    };
    let signers = urls
        .iter()
        .zip(tokens)
        .map(|(u, t)| RemoteSigner::new(u, t))
        .collect::<Result<Vec<_>, _>>()?;
    let script = policy.script_pubkey()?;
    let funding = L1FundingUtxo {
        txid: bitcoin::Txid::from_byte_array(random32()?),
        vout: 0,
        value_sats: 10_000,
        script_pubkey: script.clone(),
    };
    let commitment = L2AnchorCommitment {
        chain_id,
        l2_height,
        l2_block_hash: random32()?,
        utreexo_root_hash: random32()?,
        pegout_merkle_root: random32()?,
        zk_anchor: None,
    };
    let (tx, _) = build_unsigned_anchor_tx(
        L1OutputMode::TaprootP2tr,
        &funding,
        &commitment,
        1_000,
        script,
    )?;
    let req = AnchorSignRequest::new(&tx, &[funding.to_prevout()], policy, &commitment, &[])?;
    let outcomes: Vec<SignerOutcome> = std::thread::scope(|s| {
        let handles: Vec<_> = signers
            .iter()
            .map(|signer| s.spawn(|| signer.request(&req, timeout)))
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| SignerOutcome::Failed("panicked".into()))
            })
            .collect()
    });
    let (mut signed, mut refused) = (0, 0);
    for (url, outcome) in urls.iter().zip(outcomes) {
        match outcome {
            SignerOutcome::Signed(_) => {
                signed += 1;
                println!("{url}: SIGNED");
            }
            SignerOutcome::Refused(r) => {
                refused += 1;
                println!("{url}: refused: {}", r.code());
            }
            SignerOutcome::Failed(e) => println!("{url}: failed: {e}"),
        }
    }
    if signed > 0 {
        return Err(format!(
            "{signed} of {} signers signed a poisoned anchor: their policy is broken",
            urls.len()
        )
        .into());
    }
    if refused == 0 {
        return Err("no signer answered the drill: nothing was tested".into());
    }
    Ok(())
}

fn run_recover_command(cmd: RecoverCommand) -> CliResult<()> {
    match cmd {
        RecoverCommand::Build {
            genesis,
            checkpoints_file,
            esplora_url: url,
            recovery_keys,
            recovery_threshold,
            new_anchor_signers,
            next_recovery_keys,
            next_recovery_threshold,
            revoke_from_l1,
            anchor_output_sats,
            fee_sats,
            out,
        } => {
            let genesis = load_genesis_file(&genesis)?;
            let rules = anchoring_rules(&genesis, checkpoints_file.as_ref())?;
            let base = rules
                .amendments
                .last()
                .map(|a| a.recovery.clone())
                .or_else(|| genesis.anchoring.recovery.clone())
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
            let new_anchor_signers = parse_policies(&new_anchor_signers, "--new-anchor-signers")?;

            // The recovery script in force must be the one being spent (a stale quorum
            // would build a transaction nobody honours).
            let (network, url) = esplora_url(&genesis, url)?;
            let history = scan_authorized_anchors(&url, network, genesis.chain_id, &rules)?;
            let epochs = rules.key_epochs()?.with_recoveries(&history.recoveries);
            let max_revoke = epochs
                .max_revoke_l1_blocks()
                .unwrap_or(base.max_revoke_l1_blocks);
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
                    || earliest_mined - u64::from(revoke_from_l1) >= max_revoke
                {
                    return Err(format!(
                        "--revoke-from-l1 {revoke_from_l1} must be within the last {max_revoke} \
                         Bitcoin blocks of the recovery (tip {tip})"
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
                new_anchor_signers: &new_anchor_signers,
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
        RecoverCommand::Show {
            package,
            genesis,
            checkpoints_file,
            recovery_keys,
            recovery_threshold,
            json,
        } => {
            let pkg = read_package(&package)?;
            let genesis = load_genesis_file(&genesis)?;
            let rules = anchoring_rules(&genesis, checkpoints_file.as_ref())?;
            let given = if recovery_keys.is_empty() {
                None
            } else {
                Some(RecoveryParams {
                    keys: parse_x_only(&recovery_keys, "--recovery-key")?,
                    threshold: recovery_threshold
                        .ok_or("--recovery-threshold is required with --recovery-key")?,
                    max_revoke_l1_blocks:
                        blockchain::domain::anchor_recovery::MIN_MAX_REVOKE_L1_BLOCKS,
                })
            };
            let origin = package_quorum_origin(&pkg, &genesis, &rules, given.as_ref())?;
            let summary = pkg.summary()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("{summary}");
                println!("  quorum        {origin}");
            }
        }
        RecoverCommand::Sign {
            package,
            recovery_sk,
            expect_new_anchor_signers,
            out,
        } => {
            let mut pkg = read_package(&package)?;
            eprintln!("{}", pkg.summary()?);
            if !expect_new_anchor_signers.is_empty() {
                let as_text = |v: &[SignerPolicy]| {
                    let mut t: Vec<String> = v.iter().map(ToString::to_string).collect();
                    t.sort_unstable();
                    t
                };
                let expected = as_text(&parse_policies(
                    &expect_new_anchor_signers,
                    "--expect-new-anchor-signers",
                )?);
                let actual = as_text(&pkg.new_anchor_signers()?);
                if expected != actual {
                    return Err(format!(
                        "REFUSED: the package installs anchor signers [{}], not the expected [{}]",
                        actual.join("; "),
                        expected.join("; ")
                    )
                    .into());
                }
            }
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

/// Which known quorum the package spends: the genesis one, an amendment's, or the given one.
fn package_quorum_origin(
    pkg: &RecoveryPackage,
    genesis: &Genesis,
    rules: &AnchoringRules,
    given: Option<&RecoveryParams>,
) -> CliResult<String> {
    if pkg.chain_id != genesis.chain_id || pkg.btc_network != genesis.btc_network {
        return Err(format!(
            "the package is for chain {:#x} on {}, not this genesis (chain {:#x} on {})",
            pkg.chain_id, pkg.btc_network, genesis.chain_id, genesis.btc_network
        )
        .into());
    }
    let spent = RecoveryParams {
        keys: pkg.recovery_keys()?,
        threshold: pkg.recovery_threshold,
        max_revoke_l1_blocks: blockchain::domain::anchor_recovery::MIN_MAX_REVOKE_L1_BLOCKS,
    }
    .output_key()?;
    let same = |q: &RecoveryParams| q.output_key().is_ok_and(|k| k == spent);
    if genesis.anchoring.recovery.as_ref().is_some_and(same) {
        return Ok("the genesis recovery quorum".into());
    }
    if let Some(a) = rules.amendments.iter().find(|a| same(&a.recovery)) {
        return Ok(format!(
            "the recovery quorum of amendment {} (Bitcoin height {})",
            hex::encode(a.hash()),
            a.from_l1_height
        ));
    }
    if given.is_some_and(same) {
        return Ok("the given recovery quorum (installed by a recovery)".into());
    }
    Err(
        "the package spends a recovery quorum that is neither the genesis one, an amended \
         one, nor the one given with --recovery-key: do not sign it"
            .into(),
    )
}
