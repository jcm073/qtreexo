//! `qtreexo checkpoints ...`: release files (`checkpoints.json`) built from two independent
//! sources, and release amendments of the anchoring rules (R7b, D27/D29).

use crate::cli_anchoring::anchoring_rules;
use crate::{RpcTarget, http_call};
use blockchain::adapters::bitcoin_taproot::BitcoinNetwork;
use blockchain::adapters::checkpoint_file::{
    ExportSelection, ReleaseFile, add_checkpoint, blocking_conflict_height, checkpoints_to_json,
    confirm_with_node, load_checkpoints_file, parse_checkpoints_json, select_export_heights,
};
use blockchain::adapters::genesis_file::load_genesis_file;
use blockchain::adapters::l1_settlement::scan_authorized_anchors;
use blockchain::adapters::node_actor::{AnchoringStatus, NodeStatus};
use blockchain::adapters::rest_api::BlockResponse;
use blockchain::domain::anchor::{AnchorIndex, AnchoringAmendment, RecoveryParams, SignerPolicy};
use blockchain::domain::anchor_recovery::DEFAULT_MAX_REVOKE_L1_BLOCKS;
use blockchain::domain::crypto::Hash256;
use blockchain::domain::genesis::Genesis;
use clap::Subcommand;
use std::path::PathBuf;
use std::str::FromStr;

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum CheckpointsCommand {
    /// Write checkpoints of heights anchored on Bitcoin, confirmed block by block against a
    /// node: the anchors come from Esplora, the block hashes from the node, and both must agree
    Export {
        #[command(flatten)]
        rpc: RpcTarget,
        #[arg(long)]
        genesis: PathBuf,
        /// Esplora HTTP API URL (defaults to the genesis network's public Esplora)
        #[arg(long)]
        esplora_url: Option<String>,
        /// The highest anchored height of each window of N blocks
        #[arg(long)]
        every: Option<u64>,
        /// This anchored height (repeatable)
        #[arg(long = "at")]
        at: Vec<u64>,
        /// Keep the checkpoints and amendments of this file (its amendments also decide which
        /// anchors are authorized); conflicting checkpoints are refused
        #[arg(long)]
        merge: Option<PathBuf>,
        /// Output file (default: stdout)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Append a release amendment of the anchoring rules (new anchor signers and recovery
    /// quorum, revoking from a Bitcoin height): the last resort when the recovery quorum is
    /// lost or compromised. Every node must restart with the resulting file (hard fork)
    Amend {
        /// Release file to amend (must hold at least one checkpoint; `-` = stdin, and the
        /// result goes to stdout)
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        genesis: PathBuf,
        /// Bitcoin height Y of the amendment: the new signers authorize anchors from Y + 1
        #[arg(long)]
        from_l1_height: u64,
        /// Bitcoin height X from which every anchor and recovery (up to Y) is void
        #[arg(long)]
        revoke_from_l1: u64,
        /// Anchor signer policy `<threshold>:<x-only>,<x-only>,...` installed (repeatable,
        /// 1..=3)
        #[arg(long = "anchor-signers", required = true)]
        anchor_signers: Vec<String>,
        /// x-only key (hex) of the new recovery quorum (repeatable, 1..=5, in script order)
        #[arg(long = "recovery-key", required = true)]
        recovery_keys: Vec<String>,
        #[arg(long)]
        recovery_threshold: u8,
        #[arg(long, default_value_t = DEFAULT_MAX_REVOKE_L1_BLOCKS)]
        max_revoke_l1_blocks: u64,
        /// Why (informational, shown by `GET /anchoring`)
        #[arg(long)]
        reason: String,
        /// Esplora HTTP API URL used to check that the newest checkpoint covers the history
        /// anchored before X (defaults to the genesis network's public Esplora)
        #[arg(long)]
        esplora_url: Option<String>,
        /// Do not read Bitcoin (skips the coverage check)
        #[arg(long)]
        offline: bool,
        /// Output file (default: overwrite --file; stdout when --file is `-`)
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn esplora(genesis: &Genesis, url: Option<String>) -> CliResult<(BitcoinNetwork, String)> {
    let network = BitcoinNetwork::from_str(&genesis.btc_network)?;
    let url = url.unwrap_or_else(|| network.default_esplora_url().to_string());
    Ok((network, url))
}

fn get_json<T: serde::de::DeserializeOwned>(rpc: &RpcTarget, path: &str) -> CliResult<T> {
    let url = format!("{}{path}", rpc.rpc_url.trim_end_matches('/'));
    let (code, body) = http_call("GET", &url, rpc.api_token.as_deref(), None)?;
    if code != 200 {
        return Err(format!("GET {url}: HTTP {code}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

fn display_txid_to_internal(display: &str) -> CliResult<Hash256> {
    let mut raw: Hash256 = hex::decode(display)?
        .try_into()
        .map_err(|_| "txid must be 32 bytes")?;
    raw.reverse();
    Ok(raw)
}

fn parse_x_only(values: &[String], flag: &str) -> CliResult<Vec<[u8; 32]>> {
    values
        .iter()
        .map(|v| {
            let raw = hex::decode(v.trim()).map_err(|_| format!("{flag}: not hex"))?;
            Ok(raw
                .try_into()
                .map_err(|_| format!("{flag}: an x-only key has 32 bytes"))?)
        })
        .collect()
}

fn write_out(text: &str, out: Option<&PathBuf>) -> CliResult<()> {
    match out {
        Some(p) if p.as_os_str() != "-" => std::fs::write(p, format!("{text}\n"))?,
        _ => println!("{text}"),
    }
    Ok(())
}

/// Authorized anchors read from Bitcoin under the rules of `genesis` plus `release`.
fn anchor_index(
    genesis: &Genesis,
    release: &ReleaseFile,
    esplora_url: Option<String>,
) -> CliResult<AnchorIndex> {
    let mut rules = anchoring_rules(genesis, None)?;
    rules.amendments = release.amendments.clone();
    if !rules.enforced() {
        return Err("this network has no anchoring.signers: nothing is anchored".into());
    }
    let (network, url) = esplora(genesis, esplora_url)?;
    let history = scan_authorized_anchors(&url, network, genesis.chain_id, &rules)?;
    let epochs = rules.key_epochs()?.with_recoveries(&history.recoveries);
    let mut index = AnchorIndex::with_epochs(Default::default(), epochs);
    for a in history.anchors {
        index.insert(a);
    }
    Ok(index)
}

pub fn run_checkpoints_command(cmd: CheckpointsCommand) -> CliResult<()> {
    match cmd {
        CheckpointsCommand::Export {
            rpc,
            genesis,
            esplora_url,
            every,
            at,
            merge,
            out,
        } => {
            let genesis = load_genesis_file(&genesis)?;
            let genesis_hash = genesis.genesis_hash()?;
            let mut release = match &merge {
                Some(path) => load_checkpoints_file(path, &genesis_hash)?,
                None => ReleaseFile::default(),
            };
            let status: NodeStatus = get_json(&rpc, "/health")?;
            if status.chain_id != genesis.chain_id {
                return Err(format!(
                    "the node runs chain {:#x}, the genesis is chain {:#x}",
                    status.chain_id, genesis.chain_id
                )
                .into());
            }
            let anchoring: AnchoringStatus = get_json(&rpc, "/anchoring")?;
            let mut index = anchor_index(&genesis, &release, esplora_url)?;
            // An anchor the node saw appear above its tip is a misused key, never a checkpoint.
            for q in &anchoring.quarantined {
                index.quarantine(display_txid_to_internal(&q.l1_txid)?);
            }
            let selected =
                select_export_heights(&index, &ExportSelection { every, at }, status.height)?;
            let conflict_height = status.anchor_conflict.as_ref().and_then(|c| {
                let quarantined: Vec<&str> = anchoring
                    .quarantined
                    .iter()
                    .map(|q| q.l1_txid.as_str())
                    .collect();
                let blocking = blocking_conflict_height(c.height, &c.source, &quarantined);
                if blocking.is_none() {
                    eprintln!(
                        "note: the node's anchor conflict at height {} comes from a quarantined \
                         anchor ({}); it does not block the export",
                        c.height, c.source
                    );
                }
                blocking
            });
            confirm_with_node(&selected, conflict_height, |h| {
                let url = format!("{}/blocks/{h}", rpc.rpc_url.trim_end_matches('/'));
                let (code, body) = http_call("GET", &url, rpc.api_token.as_deref(), None)
                    .map_err(|e| e.to_string())?;
                match code {
                    200 => {
                        let block: BlockResponse =
                            serde_json::from_str(&body).map_err(|e| e.to_string())?;
                        let hash: Hash256 = hex::decode(&block.hash)
                            .ok()
                            .and_then(|b| b.try_into().ok())
                            .ok_or("node returned a malformed block hash")?;
                        Ok(Some(hash))
                    }
                    404 => Ok(None),
                    _ => Err(format!("GET {url}: HTTP {code}: {body}")),
                }
            })?;
            let added = selected.len();
            for entry in selected {
                add_checkpoint(&mut release.checkpoints, entry)?;
            }
            write_out(&checkpoints_to_json(&genesis_hash, &release)?, out.as_ref())?;
            eprintln!(
                "exported {added} checkpoints confirmed by Bitcoin and the node (file holds {}, \
                 highest {}, {} amendments)",
                release.checkpoints.len(),
                release
                    .checkpoints
                    .keys()
                    .next_back()
                    .copied()
                    .unwrap_or_default(),
                release.amendments.len()
            );
        }
        CheckpointsCommand::Amend {
            file,
            genesis,
            from_l1_height,
            revoke_from_l1,
            anchor_signers,
            recovery_keys,
            recovery_threshold,
            max_revoke_l1_blocks,
            reason,
            esplora_url,
            offline,
            out,
        } => {
            let genesis = load_genesis_file(&genesis)?;
            let genesis_hash = genesis.genesis_hash()?;
            let from_stdin = file.as_os_str() == "-";
            let mut release = if from_stdin {
                parse_checkpoints_json(&crate::read_text(&file)?, &genesis_hash)?
            } else {
                load_checkpoints_file(&file, &genesis_hash)?
            };
            if release.checkpoints.is_empty() {
                return Err(format!(
                    "{} holds no checkpoint: run `checkpoints export` first (an amendment \
                     needs checkpoints pinning the honest history)",
                    file.display()
                )
                .into());
            }
            let amendment = AnchoringAmendment {
                from_l1_height,
                revoke_from_l1,
                signers: anchor_signers
                    .iter()
                    .map(|p| p.parse::<SignerPolicy>())
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("--anchor-signers: {e}"))?,
                recovery: RecoveryParams {
                    keys: parse_x_only(&recovery_keys, "--recovery-key")?,
                    threshold: recovery_threshold,
                    max_revoke_l1_blocks,
                },
                reason,
            };
            let before = release.clone();
            release.amendments.push(amendment.clone());
            let mut rules = anchoring_rules(&genesis, None)?;
            rules.amendments = release.amendments.clone();
            rules.key_epochs()?;
            if !offline {
                let index = anchor_index(&genesis, &before, esplora_url)?;
                let newest = release.checkpoints.keys().next_back().copied();
                let last_before_x = index
                    .anchors()
                    .filter(|a| a.l1_height < revoke_from_l1)
                    .map(|a| a.l2_height)
                    .max();
                if let (Some(cp), Some(anchored)) = (newest, last_before_x)
                    && cp < anchored
                {
                    eprintln!(
                        "WARNING: the newest checkpoint ({cp}) is below the last height \
                         anchored before Bitcoin {revoke_from_l1} ({anchored}): the history \
                         between them loses its anchors; export a checkpoint up to {anchored} \
                         first"
                    );
                }
            }
            let target = out.as_ref().or((!from_stdin).then_some(&file));
            write_out(&checkpoints_to_json(&genesis_hash, &release)?, target)?;
            eprintln!(
                "amendment {} appended: anchor signers from Bitcoin {}, everything in [{}, {}] \
                 void; restart every node with this file",
                hex::encode(amendment.hash()),
                from_l1_height + 1,
                revoke_from_l1,
                from_l1_height
            );
        }
    }
    Ok(())
}
