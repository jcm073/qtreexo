//! `checkpoints.json`: operator-trusted `height -> block hash` pairs, distributed with a
//! release so a node without Bitcoin access can still refuse a forged history (R6, D16), plus
//! the release amendments of the anchoring rules (R7b, D27).
//!
//! ```json
//! {
//!   "genesis_hash": "<hex>",
//!   "checkpoints": [ { "height": 4096, "block_hash": "<hex>" } ],
//!   "anchoring_amendments": [ {
//!     "from_l1_height": 912345, "revoke_from_l1": 912000,
//!     "signers": [ { "keys": ["<x-only>", "<x-only>", "<x-only>"], "threshold": 2 } ],
//!     "recovery": { "keys": ["<x-only>"], "threshold": 1, "max_revoke_l1_blocks": 4032 },
//!     "reason": "..."
//!   } ]
//! }
//! ```

use crate::domain::anchor::{
    AnchorIndex, AnchoringAmendment, RecoveryParams, SignerPolicy, parse_checkpoint,
};
use crate::domain::anchor_recovery::validate_amendments;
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

/// `anchoring_amendments[].recovery`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AmendmentRecoveryJson {
    pub keys: Vec<String>,
    pub threshold: u8,
    pub max_revoke_l1_blocks: u64,
}

/// `anchoring_amendments[].signers[]`: an m-of-n anchor signer policy.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AmendmentSignersJson {
    pub keys: Vec<String>,
    pub threshold: u8,
}

/// One release amendment of the anchoring rules.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AmendmentJson {
    pub from_l1_height: u64,
    pub revoke_from_l1: u64,
    pub signers: Vec<AmendmentSignersJson>,
    pub recovery: AmendmentRecoveryJson,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CheckpointsFileJson {
    /// Genesis these checkpoints belong to (hex); must match the node's `--genesis`.
    pub genesis_hash: String,
    pub checkpoints: Vec<CheckpointJson>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchoring_amendments: Vec<AmendmentJson>,
}

/// What a release's `checkpoints.json` carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseFile {
    pub checkpoints: BTreeMap<u64, Hash256>,
    pub amendments: Vec<AnchoringAmendment>,
}

impl ReleaseFile {
    /// File rules: amendments are valid and in order, and come with at least one checkpoint
    /// (checkpoints pin the honest history even against anchors the amendment cannot reach).
    pub fn validate(&self) -> Result<(), String> {
        validate_amendments(&self.amendments).map_err(|e| e.to_string())?;
        if !self.amendments.is_empty() && self.checkpoints.is_empty() {
            return Err("an anchoring amendment requires at least one checkpoint".into());
        }
        Ok(())
    }
}

fn x_only_hex(v: &str, what: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(v.trim()).map_err(|_| format!("{what}: not hex"))?;
    raw.try_into()
        .map_err(|_| format!("{what}: an x-only key has 32 bytes"))
}

impl AmendmentJson {
    pub fn to_amendment(&self) -> Result<AnchoringAmendment, String> {
        let keys = |v: &[String], what: &str| {
            v.iter()
                .map(|k| x_only_hex(k, what))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(AnchoringAmendment {
            from_l1_height: self.from_l1_height,
            revoke_from_l1: self.revoke_from_l1,
            signers: self
                .signers
                .iter()
                .map(|p| {
                    Ok::<_, String>(SignerPolicy::new(
                        keys(&p.keys, "anchoring_amendments[].signers[].keys")?,
                        p.threshold,
                    ))
                })
                .collect::<Result<_, _>>()?,
            recovery: RecoveryParams {
                keys: keys(&self.recovery.keys, "anchoring_amendments[].recovery.keys")?,
                threshold: self.recovery.threshold,
                max_revoke_l1_blocks: self.recovery.max_revoke_l1_blocks,
            },
            reason: self.reason.clone(),
        })
    }

    pub fn from_amendment(a: &AnchoringAmendment) -> Self {
        Self {
            from_l1_height: a.from_l1_height,
            revoke_from_l1: a.revoke_from_l1,
            signers: a
                .signers
                .iter()
                .map(|p| AmendmentSignersJson {
                    keys: p.keys.iter().map(hex::encode).collect(),
                    threshold: p.threshold,
                })
                .collect(),
            recovery: AmendmentRecoveryJson {
                keys: a.recovery.keys.iter().map(hex::encode).collect(),
                threshold: a.recovery.threshold,
                max_revoke_l1_blocks: a.recovery.max_revoke_l1_blocks,
            },
            reason: a.reason.clone(),
        }
    }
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
pub fn parse_checkpoints_json(text: &str, genesis_hash: &Hash256) -> Result<ReleaseFile, String> {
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
    let mut out = ReleaseFile::default();
    for c in &file.checkpoints {
        add_checkpoint(
            &mut out.checkpoints,
            parse_checkpoint(&format!("{}:{}", c.height, c.block_hash))?,
        )?;
    }
    out.amendments = file
        .anchoring_amendments
        .iter()
        .map(AmendmentJson::to_amendment)
        .collect::<Result<_, _>>()?;
    out.validate()?;
    Ok(out)
}

/// Writes a validated checkpoints file for network `genesis_hash`.
pub fn checkpoints_to_json(
    genesis_hash: &Hash256,
    release: &ReleaseFile,
) -> Result<String, String> {
    release.validate()?;
    let file = CheckpointsFileJson {
        genesis_hash: hex::encode(genesis_hash),
        checkpoints: release
            .checkpoints
            .iter()
            .map(|(height, hash)| CheckpointJson {
                height: *height,
                block_hash: hex::encode(hash),
            })
            .collect(),
        anchoring_amendments: release
            .amendments
            .iter()
            .map(AmendmentJson::from_amendment)
            .collect(),
    };
    serde_json::to_string_pretty(&file).map_err(|e| e.to_string())
}

/// Which anchored heights `checkpoints export` writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportSelection {
    /// The highest anchored height of each window `[kN, (k+1)N)`.
    pub every: Option<u64>,
    /// These heights, each of which must be anchored.
    pub at: Vec<u64>,
}

/// Picks the checkpoints to export from `index` (built from Bitcoin with the epochs of the
/// rules in force and the node's quarantine): only authorized, mature, non-quarantined L1
/// anchors at heights `1..=node_tip`.
pub fn select_export_heights(
    index: &AnchorIndex,
    selection: &ExportSelection,
    node_tip: u64,
) -> Result<BTreeMap<u64, Hash256>, String> {
    if selection.every.is_none() && selection.at.is_empty() {
        return Err("choose the heights with --every N and/or --at h".into());
    }
    if selection.every == Some(0) {
        return Err("--every must be at least 1".into());
    }
    let anchored: BTreeMap<u64, Hash256> = index
        .anchors()
        .filter(|a| !index.is_quarantined(&a.l1_txid) && (1..=node_tip).contains(&a.l2_height))
        .map(|a| (a.l2_height, a.l2_block_hash))
        .collect();
    let mut out = BTreeMap::new();
    if let Some(n) = selection.every {
        let mut windows: BTreeMap<u64, (u64, Hash256)> = BTreeMap::new();
        for (h, hash) in &anchored {
            windows.insert(h / n, (*h, *hash));
        }
        out.extend(windows.into_values());
    }
    for h in &selection.at {
        let hash = anchored.get(h).ok_or_else(|| {
            format!("--at {h}: no authorized, mature, non-quarantined anchor at that height")
        })?;
        out.insert(*h, *hash);
    }
    if out.is_empty() {
        return Err("no anchored height to export".into());
    }
    Ok(out)
}

/// Second source: every exported height must hold the same block on the node, and the node
/// must not be in anchor conflict at or below the highest one.
pub fn confirm_with_node(
    selected: &BTreeMap<u64, Hash256>,
    node_conflict_height: Option<u64>,
    mut node_hash: impl FnMut(u64) -> Result<Option<Hash256>, String>,
) -> Result<(), String> {
    let Some(max) = selected.keys().next_back() else {
        return Ok(());
    };
    if let Some(c) = node_conflict_height
        && c <= *max
    {
        return Err(format!(
            "the node is in anchor conflict at height {c}: resolve it before exporting"
        ));
    }
    for (h, anchored) in selected {
        match node_hash(*h)? {
            Some(actual) if actual == *anchored => {}
            Some(actual) => {
                return Err(format!(
                    "height {h}: the node holds {} but Bitcoin anchors {}",
                    hex::encode(actual),
                    hex::encode(anchored)
                ));
            }
            None => return Err(format!("height {h}: the node has no block there")),
        }
    }
    Ok(())
}

/// The height at which a node's anchor conflict blocks an export, if it does. A live node
/// alerts when the block at a quarantined anchor's height arrives (`source` =
/// `l1:<l1 height>:<display txid>`): that conflict is the misuse being handled, not a doubt
/// about the node's chain.
pub fn blocking_conflict_height(
    height: u64,
    source: &str,
    quarantined_txids: &[&str],
) -> Option<u64> {
    let from_quarantine = source
        .strip_prefix("l1:")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(_, txid)| quarantined_txids.contains(&txid));
    (!from_quarantine).then_some(height)
}

/// Reads and parses a checkpoints file.
pub fn load_checkpoints_file(path: &Path, genesis_hash: &Hash256) -> Result<ReleaseFile, String> {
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
        let release = parse_checkpoints_json(&text, &g).unwrap();
        assert_eq!(release.checkpoints.get(&8), Some(&[0x22; 32]));
        assert!(release.amendments.is_empty());
        assert!(parse_checkpoints_json(&text, &[0x33; 32]).is_err());
    }

    #[test]
    fn conflicting_entries_are_rejected() {
        let mut out = BTreeMap::new();
        add_checkpoint(&mut out, (8, [1; 32])).unwrap();
        add_checkpoint(&mut out, (8, [1; 32])).unwrap();
        assert!(add_checkpoint(&mut out, (8, [2; 32])).is_err());
    }

    fn xonly(seed: u8) -> [u8; 32] {
        crate::domain::vault::x_only_public_key(&[seed; 32]).unwrap()
    }

    fn amendment() -> AnchoringAmendment {
        AnchoringAmendment {
            from_l1_height: 900,
            revoke_from_l1: 850,
            signers: vec![SignerPolicy::new(vec![xonly(4), xonly(7), xonly(8)], 2)],
            recovery: RecoveryParams {
                keys: vec![xonly(5), xonly(6)],
                threshold: 1,
                max_revoke_l1_blocks: 144,
            },
            reason: "quorum lost".into(),
        }
    }

    #[test]
    fn amendments_round_trip_and_need_a_checkpoint() {
        let g = [0x11u8; 32];
        let mut release = ReleaseFile {
            checkpoints: BTreeMap::from([(8, [0x22; 32])]),
            amendments: vec![amendment()],
        };
        let text = checkpoints_to_json(&g, &release).unwrap();
        assert_eq!(parse_checkpoints_json(&text, &g).unwrap(), release);
        assert!(
            parse_checkpoints_json(&text, &[0x33; 32]).is_err(),
            "other genesis"
        );

        release.checkpoints.clear();
        assert!(checkpoints_to_json(&g, &release).is_err());
        let orphan = format!(
            r#"{{"genesis_hash":"{}","checkpoints":[],"anchoring_amendments":[{}]}}"#,
            hex::encode(g),
            serde_json::to_string(&AmendmentJson::from_amendment(&amendment())).unwrap()
        );
        let err = parse_checkpoints_json(&orphan, &g).unwrap_err();
        assert!(err.contains("at least one checkpoint"), "{err}");

        let mut bad = amendment();
        bad.revoke_from_l1 = 901;
        let release = ReleaseFile {
            checkpoints: BTreeMap::from([(8, [0x22; 32])]),
            amendments: vec![bad],
        };
        assert!(checkpoints_to_json(&g, &release).is_err(), "X > Y");
    }

    fn anchor(l2: u64, l1: u64, txid: u8, hash: u8) -> crate::domain::anchor::AnchorRecord {
        crate::domain::anchor::AnchorRecord {
            l2_height: l2,
            l2_block_hash: [hash; 32],
            l1_height: l1,
            l1_txid: [txid; 32],
            signer: [0; 32],
        }
    }

    #[test]
    fn export_picks_the_highest_anchor_per_window_and_skips_quarantine() {
        let mut index = AnchorIndex::new(BTreeMap::new());
        for (l2, l1, txid) in [(3, 10, 1), (7, 11, 2), (9, 12, 3), (14, 13, 4), (30, 14, 5)] {
            index.insert(anchor(l2, l1, txid, l2 as u8));
        }
        index.quarantine([4; 32]);
        let every = ExportSelection {
            every: Some(8),
            at: vec![],
        };
        // Tip 20: 30 is above it, 14 is quarantined; windows [0,8) -> 7, [8,16) -> 9.
        let got = select_export_heights(&index, &every, 20).unwrap();
        assert_eq!(got.keys().copied().collect::<Vec<_>>(), vec![7, 9]);
        assert_eq!(got[&9], [9; 32]);
        let at = ExportSelection {
            every: None,
            at: vec![3],
        };
        assert_eq!(select_export_heights(&index, &at, 20).unwrap().len(), 1);
        for bad in [14, 5, 30] {
            let sel = ExportSelection {
                every: None,
                at: vec![bad],
            };
            assert!(
                select_export_heights(&index, &sel, 20).is_err(),
                "--at {bad}"
            );
        }
        assert!(select_export_heights(&index, &ExportSelection::default(), 20).is_err());
        let zero = ExportSelection {
            every: Some(0),
            at: vec![],
        };
        assert!(select_export_heights(&index, &zero, 20).is_err());
    }

    #[test]
    fn only_conflicts_outside_the_quarantine_block_an_export() {
        let q = ["ab".repeat(32)];
        let q: Vec<&str> = q.iter().map(String::as_str).collect();
        let from_q = format!("l1:1005:{}", "ab".repeat(32));
        assert_eq!(blocking_conflict_height(6, &from_q, &q), None);
        let other = format!("l1:1005:{}", "cd".repeat(32));
        assert_eq!(blocking_conflict_height(6, &other, &q), Some(6));
        assert_eq!(blocking_conflict_height(6, "checkpoint", &q), Some(6));
    }

    #[test]
    fn export_needs_the_node_to_agree() {
        let selected = BTreeMap::from([(7, [7u8; 32]), (9, [9u8; 32])]);
        let same = |h: u64| Ok(Some([h as u8; 32]));
        assert!(confirm_with_node(&selected, None, same).is_ok());
        assert!(
            confirm_with_node(&selected, Some(10), same).is_ok(),
            "conflict above"
        );
        assert!(confirm_with_node(&selected, Some(9), same).is_err());
        let diverged = |h: u64| Ok(Some(if h == 9 { [1u8; 32] } else { [h as u8; 32] }));
        let err = confirm_with_node(&selected, None, diverged).unwrap_err();
        assert!(err.contains("height 9"), "{err}");
        assert!(confirm_with_node(&selected, None, |_| Ok(None)).is_err());
    }
}
