//! `checkpoints.json`: operator-trusted `height -> block hash` pairs, distributed with a
//! release so a node without Bitcoin access can still refuse a forged history (R6, D16).
//!
//! ```json
//! { "genesis_hash": "<hex>", "checkpoints": [ { "height": 4096, "block_hash": "<hex>" } ] }
//! ```

use crate::domain::anchor::parse_checkpoint;
use crate::domain::crypto::Hash256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Upper bound on a checkpoints file (≈ 10k entries).
const MAX_CHECKPOINT_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CheckpointJson {
    pub height: u64,
    pub block_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CheckpointsFileJson {
    /// Genesis these checkpoints belong to (hex); must match the node's `--genesis`.
    pub genesis_hash: String,
    pub checkpoints: Vec<CheckpointJson>,
}

/// Merges `entry` into `out`, rejecting two different hashes for one height.
pub fn add_checkpoint(
    out: &mut BTreeMap<u64, Hash256>,
    (height, hash): (u64, Hash256),
) -> Result<(), String> {
    match out.insert(height, hash) {
        Some(prev) if prev != hash => Err(format!(
            "conflicting checkpoints for height {height}: {} and {}",
            hex::encode(prev),
            hex::encode(hash)
        )),
        _ => Ok(()),
    }
}

/// Parses a checkpoints file for network `genesis_hash`.
pub fn parse_checkpoints_json(
    text: &str,
    genesis_hash: &Hash256,
) -> Result<BTreeMap<u64, Hash256>, String> {
    let file: CheckpointsFileJson =
        serde_json::from_str(text).map_err(|e| format!("malformed checkpoints JSON: {e}"))?;
    if !file
        .genesis_hash
        .trim()
        .eq_ignore_ascii_case(&hex::encode(genesis_hash))
    {
        return Err(format!(
            "checkpoints belong to genesis {}, not {}",
            file.genesis_hash,
            hex::encode(genesis_hash)
        ));
    }
    let mut out = BTreeMap::new();
    for c in &file.checkpoints {
        add_checkpoint(
            &mut out,
            parse_checkpoint(&format!("{}:{}", c.height, c.block_hash))?,
        )?;
    }
    Ok(out)
}

/// Reads and parses a checkpoints file.
pub fn load_checkpoints_file(
    path: &Path,
    genesis_hash: &Hash256,
) -> Result<BTreeMap<u64, Hash256>, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
        .len();
    if len > MAX_CHECKPOINT_FILE_BYTES {
        return Err(format!(
            "{} exceeds {MAX_CHECKPOINT_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    parse_checkpoints_json(&text, genesis_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_checks_genesis() {
        let g = [0x11u8; 32];
        let text = format!(
            r#"{{"genesis_hash":"{}","checkpoints":[{{"height":8,"block_hash":"{}"}}]}}"#,
            hex::encode(g),
            "22".repeat(32)
        );
        let cps = parse_checkpoints_json(&text, &g).unwrap();
        assert_eq!(cps.get(&8), Some(&[0x22; 32]));
        assert!(parse_checkpoints_json(&text, &[0x33; 32]).is_err());
    }

    #[test]
    fn conflicting_entries_are_rejected() {
        let mut out = BTreeMap::new();
        add_checkpoint(&mut out, (8, [1; 32])).unwrap();
        add_checkpoint(&mut out, (8, [1; 32])).unwrap();
        assert!(add_checkpoint(&mut out, (8, [2; 32])).is_err());
    }
}
