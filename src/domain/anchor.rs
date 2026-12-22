//! R6: Bitcoin L1 anchors as the clock that orders competing L2 histories.
//!
//! Retired committee keys can sign an alternative chain from an old epoch at any time. The
//! BFT gives finality to whoever followed the network live, not to a node that joins later.
//! The rule closing that gap: **for each anchored L2 height, the block of the earliest
//! authorized anchor confirmed on Bitcoin wins**. An anchor is authorized when its
//! transaction spends a P2TR key-path output of one of the genesis `anchoring.keys`.
//!
//! An anchor never makes a block valid (every block still needs its committee's quorum); it
//! only decides which of two valid chains existed first. Operator checkpoints follow the
//! same rule and take precedence over L1 anchors (recovery from a leaked anchor key).
//!
//! R7: which keys authorize an anchor depends on its Bitcoin height ([`KeyEpochs`], replaced
//! by recovery transactions), and a live node quarantines anchors that appear above its tip
//! (an honest anchor never precedes its block).

pub use crate::domain::anchor_recovery::{
    AnchoringAmendment, AppliedAmendment, KeyEpochs, OutputKey, RecoveryParams,
};
use crate::domain::crypto::Hash256;
use crate::domain::error::DomainError;
use bitcoin::ScriptBuf;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A genesis authorizes at most this many anchor keys (any one of them may anchor).
pub const MAX_ANCHOR_KEYS: usize = 3;

/// Default for `anchoring.max_gap_blocks`: L2 blocks the newest anchored height may lag
/// behind the tip before the node warns. The lag always includes the anchor interval plus 6
/// L1 confirmations (about 1 h on mainnet, ~1800 blocks at the default 2 s block interval).
pub const DEFAULT_ANCHOR_MAX_GAP_BLOCKS: u64 = 4096;

/// Anchoring rules of a network (genesis `anchoring` section).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchoringParams {
    /// x-only secp256k1 keys whose P2TR key-path spends authorize an anchor. Empty: anchors
    /// are not enforced (dev networks).
    pub keys: Vec<[u8; 32]>,
    /// Monitoring only (not consensus): warn when the newest anchored height is more than
    /// this many blocks behind the tip.
    pub max_gap_blocks: u64,
    /// Cold quorum that replaces `keys` through Bitcoin recovery transactions (R7). Required
    /// whenever `keys` is not empty.
    #[serde(default)]
    pub recovery: Option<RecoveryParams>,
}

impl Default for AnchoringParams {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            max_gap_blocks: DEFAULT_ANCHOR_MAX_GAP_BLOCKS,
            recovery: None,
        }
    }
}

impl AnchoringParams {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.keys.len() > MAX_ANCHOR_KEYS {
            return Err(DomainError::InvalidGenesis(
                "anchoring.keys holds at most 3 keys",
            ));
        }
        for (i, key) in self.keys.iter().enumerate() {
            if XOnlyPublicKey::from_slice(key).is_err() {
                return Err(DomainError::InvalidGenesis(
                    "anchoring.keys holds an invalid x-only key",
                ));
            }
            if self.keys[..i].contains(key) {
                return Err(DomainError::InvalidGenesis(
                    "anchoring.keys holds a duplicate key",
                ));
            }
        }
        if self.max_gap_blocks == 0 {
            return Err(DomainError::InvalidGenesis(
                "anchoring.max_gap_blocks must be at least 1",
            ));
        }
        match (&self.recovery, self.keys.is_empty()) {
            (None, false) => Err(DomainError::InvalidGenesis(
                "anchoring.recovery is required with anchoring.keys",
            )),
            (Some(_), true) => Err(DomainError::InvalidGenesis(
                "anchoring.recovery needs anchoring.keys",
            )),
            (Some(r), false) => r.validate(),
            (None, true) => Ok(()),
        }
    }

    /// Anchors are enforced on this network.
    pub fn enforced(&self) -> bool {
        !self.keys.is_empty()
    }
}

/// Anchoring rules a node or verifier enforces: the genesis section plus the release
/// amendments of its `checkpoints.json` (R7b, §16.14).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchoringRules {
    pub params: AnchoringParams,
    pub amendments: Vec<AnchoringAmendment>,
}

impl From<AnchoringParams> for AnchoringRules {
    fn from(params: AnchoringParams) -> Self {
        Self {
            params,
            amendments: Vec::new(),
        }
    }
}

impl AnchoringRules {
    pub fn new(params: AnchoringParams, amendments: Vec<AnchoringAmendment>) -> Self {
        Self { params, amendments }
    }

    /// Anchors are enforced on this network.
    pub fn enforced(&self) -> bool {
        self.params.enforced()
    }

    /// The key epochs of the genesis and the amendments, before any recovery.
    pub fn key_epochs(&self) -> Result<KeyEpochs, DomainError> {
        KeyEpochs::from_rules(&self.params, &self.amendments)
    }
}

/// `script_pubkey` an anchor transaction must spend: the key-path-only P2TR of `key`
/// (BIP-86 style tweak, no script tree). Network independent.
pub fn anchor_key_script(key: &[u8; 32]) -> Result<ScriptBuf, DomainError> {
    let xonly = XOnlyPublicKey::from_slice(key)
        .map_err(|_| DomainError::InvalidGenesis("anchor key is not a valid x-only key"))?;
    Ok(ScriptBuf::new_p2tr(
        &Secp256k1::verification_only(),
        xonly,
        None,
    ))
}

/// An authorized anchor with at least `MIN_L1_CONFIRMATIONS` on Bitcoin.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorRecord {
    pub l2_height: u64,
    pub l2_block_hash: Hash256,
    pub l1_height: u64,
    /// Bitcoin txid (internal byte order).
    pub l1_txid: Hash256,
    /// Output key of the P2TR anchor-key output the transaction spends (R7: authorization
    /// depends on which key signed and when).
    pub signer: OutputKey,
}

impl AnchorRecord {
    /// Deterministic "earlier" order: lower L1 height, then lower txid.
    pub fn precedes(&self, other: &AnchorRecord) -> bool {
        (self.l1_height, self.l1_txid) < (other.l1_height, other.l1_txid)
    }
}

/// Where the hash expected at a height comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorSource {
    Checkpoint,
    L1 { l1_height: u64, l1_txid: Hash256 },
}

/// The block hash a height must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedBlock {
    pub block_hash: Hash256,
    pub source: AnchorSource,
}

/// Per L2 height, the earliest authorized L1 anchor, plus operator checkpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchorIndex {
    anchors: BTreeMap<u64, AnchorRecord>,
    checkpoints: BTreeMap<u64, Hash256>,
    /// Every anchor seen from any key that was ever authorized (re-filtered on a recovery).
    raw: Vec<AnchorRecord>,
    epochs: KeyEpochs,
    /// Anchors this node saw appear above its tip while live (R7, §16.6): not enforced.
    quarantined: BTreeSet<Hash256>,
}

impl AnchorIndex {
    /// Index where every signer counts (pre-filtered sources and networks without anchor keys).
    pub fn new(checkpoints: BTreeMap<u64, Hash256>) -> Self {
        Self::with_epochs(checkpoints, KeyEpochs::unrestricted())
    }

    /// Index that counts only anchors authorized by `epochs`.
    pub fn with_epochs(checkpoints: BTreeMap<u64, Hash256>, epochs: KeyEpochs) -> Self {
        Self {
            anchors: BTreeMap::new(),
            checkpoints,
            raw: Vec::new(),
            epochs,
            quarantined: BTreeSet::new(),
        }
    }

    /// Adds an observed anchor. Returns `true` when the index changed at its height (first
    /// authorized anchor there, or one earlier than the current winner).
    pub fn insert(&mut self, record: AnchorRecord) -> bool {
        if self.raw.contains(&record) {
            return false;
        }
        self.raw.push(record);
        self.place(record)
    }

    fn place(&mut self, record: AnchorRecord) -> bool {
        if !self.epochs.authorizes(&record.signer, record.l1_height) {
            return false;
        }
        match self.anchors.get(&record.l2_height) {
            Some(current) if !record.precedes(current) => false,
            _ => {
                self.anchors.insert(record.l2_height, record);
                true
            }
        }
    }

    /// Replaces the key epochs (a recovery took effect) and recomputes every winner. Returns
    /// whether any height changed.
    pub fn set_epochs(&mut self, epochs: KeyEpochs) -> bool {
        self.epochs = epochs;
        let before = std::mem::take(&mut self.anchors);
        for record in self.raw.clone() {
            self.place(record);
        }
        before != self.anchors
    }

    pub fn epochs(&self) -> &KeyEpochs {
        &self.epochs
    }

    /// Stops enforcing the anchor `l1_txid` (it appeared above a live node's tip).
    pub fn quarantine(&mut self, l1_txid: Hash256) -> bool {
        self.quarantined.insert(l1_txid)
    }

    pub fn is_quarantined(&self, l1_txid: &Hash256) -> bool {
        self.quarantined.contains(l1_txid)
    }

    /// Winning anchors currently in quarantine, by L2 height.
    pub fn quarantined_anchors(&self) -> impl Iterator<Item = &AnchorRecord> {
        self.anchors
            .values()
            .filter(|a| self.quarantined.contains(&a.l1_txid))
    }

    /// What block application enforces at `height`: like [`Self::expected`], but a
    /// quarantined winning anchor is not enforced.
    pub fn expected_enforced(&self, height: u64) -> Option<ExpectedBlock> {
        self.expected(height).filter(|e| match e.source {
            AnchorSource::Checkpoint => true,
            AnchorSource::L1 { l1_txid, .. } => !self.quarantined.contains(&l1_txid),
        })
    }

    /// Hash a block at `height` must have: a checkpoint first, then the winning anchor.
    pub fn expected(&self, height: u64) -> Option<ExpectedBlock> {
        if let Some(hash) = self.checkpoints.get(&height) {
            return Some(ExpectedBlock {
                block_hash: *hash,
                source: AnchorSource::Checkpoint,
            });
        }
        self.anchors.get(&height).map(|a| ExpectedBlock {
            block_hash: a.l2_block_hash,
            source: AnchorSource::L1 {
                l1_height: a.l1_height,
                l1_txid: a.l1_txid,
            },
        })
    }

    /// Rejects a block at `height` whose hash contradicts the enforced index (checkpoints and
    /// non-quarantined anchors).
    pub fn check(&self, height: u64, block_hash: &Hash256) -> Result<(), DomainError> {
        match self.expected_enforced(height) {
            Some(e) if e.block_hash != *block_hash => Err(DomainError::AnchorConflict {
                height,
                anchored: e.block_hash,
                actual: *block_hash,
            }),
            _ => Ok(()),
        }
    }

    /// Winning L1 anchor at `height`.
    pub fn anchor_at(&self, height: u64) -> Option<&AnchorRecord> {
        self.anchors.get(&height)
    }

    /// First L1-anchored height `>= height` (the anchor protecting a block at `height`);
    /// quarantined anchors protect nothing.
    pub fn first_anchor_from(&self, height: u64) -> Option<&AnchorRecord> {
        self.anchors
            .range(height..)
            .map(|(_, a)| a)
            .find(|a| !self.quarantined.contains(&a.l1_txid))
    }

    /// Highest L2 height with an enforced (not quarantined) L1 anchor.
    pub fn latest_anchored_height(&self) -> Option<u64> {
        self.anchors
            .values()
            .rev()
            .find(|a| !self.quarantined.contains(&a.l1_txid))
            .map(|a| a.l2_height)
    }

    pub fn anchors(&self) -> impl Iterator<Item = &AnchorRecord> {
        self.anchors.values()
    }

    pub fn checkpoints(&self) -> &BTreeMap<u64, Hash256> {
        &self.checkpoints
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

/// Trust check of a Peg-Out proof's anchor link target (R6b): the linked block must be the
/// one the index expects at its height (a checkpoint, else the winning authorized anchor).
/// Returns where that expectation came from.
pub fn verify_anchor_target(
    index: &AnchorIndex,
    height: u64,
    block_hash: &Hash256,
) -> Result<AnchorSource, DomainError> {
    let expected = index
        .expected(height)
        .ok_or(DomainError::InvalidPegOutProof(
            "no authorized L1 anchor or trusted checkpoint at the linked height",
        ))?;
    index.check(height, block_hash)?;
    Ok(expected.source)
}

/// Parses a `<height>:<block hash hex>` checkpoint.
pub fn parse_checkpoint(s: &str) -> Result<(u64, Hash256), String> {
    let (h, hash) = s
        .split_once(':')
        .ok_or_else(|| format!("checkpoint '{s}' must be <height>:<block hash hex>"))?;
    let height: u64 = h
        .trim()
        .parse()
        .map_err(|e| format!("checkpoint '{s}': height: {e}"))?;
    if height == 0 {
        return Err(format!("checkpoint '{s}': height must be at least 1"));
    }
    let hash = hex::decode(hash.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| format!("checkpoint '{s}': block hash must be 32 bytes of hex"))?;
    Ok((height, hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(l2: u64, hash: u8, l1: u64, txid: u8) -> AnchorRecord {
        AnchorRecord {
            l2_height: l2,
            l2_block_hash: [hash; 32],
            l1_height: l1,
            l1_txid: [txid; 32],
            signer: [0xaa; 32],
        }
    }

    #[test]
    fn earliest_anchor_wins_with_txid_tiebreak() {
        let mut idx = AnchorIndex::default();
        assert!(idx.insert(rec(8, 1, 120, 9)));
        assert!(!idx.insert(rec(8, 2, 130, 1)), "later L1 height loses");
        assert!(
            !idx.insert(rec(8, 2, 120, 9)),
            "same anchor is not a change"
        );
        assert!(
            idx.insert(rec(8, 3, 120, 4)),
            "same L1 height: lower txid wins"
        );
        assert!(idx.insert(rec(8, 4, 110, 200)), "earlier L1 height wins");
        assert_eq!(idx.anchor_at(8).unwrap().l2_block_hash, [4; 32]);
        assert!(idx.check(8, &[4; 32]).is_ok());
        assert_eq!(
            idx.check(8, &[3; 32]),
            Err(DomainError::AnchorConflict {
                height: 8,
                anchored: [4; 32],
                actual: [3; 32]
            })
        );
        assert!(idx.check(9, &[7; 32]).is_ok(), "unanchored height is free");
    }

    #[test]
    fn checkpoints_take_precedence_over_anchors() {
        let mut idx = AnchorIndex::new(BTreeMap::from([(8, [5; 32])]));
        idx.insert(rec(8, 1, 120, 9));
        assert_eq!(idx.expected(8).unwrap().source, AnchorSource::Checkpoint);
        assert!(idx.check(8, &[5; 32]).is_ok());
        assert!(idx.check(8, &[1; 32]).is_err());
    }

    #[test]
    fn first_anchor_from_and_latest() {
        let mut idx = AnchorIndex::default();
        idx.insert(rec(4, 1, 100, 1));
        idx.insert(rec(12, 2, 110, 2));
        assert_eq!(idx.first_anchor_from(5).unwrap().l2_height, 12);
        assert_eq!(idx.first_anchor_from(4).unwrap().l2_height, 4);
        assert!(idx.first_anchor_from(13).is_none());
        assert_eq!(idx.latest_anchored_height(), Some(12));
    }

    #[test]
    fn anchoring_params_rules() {
        let key = crate::domain::vault::x_only_public_key(&[7u8; 32]).unwrap();
        let other = crate::domain::vault::x_only_public_key(&[8u8; 32]).unwrap();
        let ok = AnchoringParams {
            keys: vec![key, other],
            max_gap_blocks: 16,
            recovery: Some(RecoveryParams {
                keys: vec![key],
                threshold: 1,
                max_revoke_l1_blocks: 144,
            }),
        };
        assert!(ok.validate().is_ok());
        assert!(ok.enforced());
        assert!(AnchoringParams::default().validate().is_ok());
        assert!(!AnchoringParams::default().enforced());
        let dup = AnchoringParams {
            keys: vec![key, key],
            ..ok.clone()
        };
        assert!(dup.validate().is_err());
        let distinct: Vec<[u8; 32]> = (1..=4u8)
            .map(|i| crate::domain::vault::x_only_public_key(&[i; 32]).unwrap())
            .collect();
        let three = AnchoringParams {
            keys: distinct[..3].to_vec(),
            ..ok.clone()
        };
        assert!(three.validate().is_ok());
        let too_many = AnchoringParams {
            keys: distinct,
            ..ok.clone()
        };
        assert!(too_many.validate().is_err(), "4 distinct keys");
        let bad_key = AnchoringParams {
            keys: vec![[0u8; 32]],
            ..ok.clone()
        };
        assert!(bad_key.validate().is_err());
        let no_gap = AnchoringParams {
            max_gap_blocks: 0,
            ..ok.clone()
        };
        assert!(no_gap.validate().is_err());
        let no_recovery = AnchoringParams {
            recovery: None,
            ..ok.clone()
        };
        assert!(
            no_recovery.validate().is_err(),
            "keys need a recovery quorum"
        );
        let orphan = AnchoringParams {
            keys: vec![],
            ..ok.clone()
        };
        assert!(orphan.validate().is_err(), "recovery without keys");
        let bad_recovery = AnchoringParams {
            recovery: Some(RecoveryParams {
                threshold: 2,
                ..ok.recovery.clone().unwrap()
            }),
            ..ok
        };
        assert!(bad_recovery.validate().is_err(), "2 of 1");
    }

    #[test]
    fn epochs_filter_and_recompute_the_winners() {
        let (a, b) = ([0xaa; 32], [0xbb; 32]);
        let epochs = |cut: Option<u64>| {
            let p = AnchoringParams {
                keys: vec![crate::domain::vault::x_only_public_key(&[1; 32]).unwrap()],
                recovery: Some(RecoveryParams {
                    keys: vec![crate::domain::vault::x_only_public_key(&[2; 32]).unwrap()],
                    threshold: 1,
                    max_revoke_l1_blocks: 144,
                }),
                ..AnchoringParams::default()
            };
            let e = KeyEpochs::from_genesis(&p).unwrap();
            let genesis_key = e.current_keys()[0];
            let r0 = e.current_recovery_key().unwrap();
            let recs: Vec<_> = cut
                .map(|h| crate::domain::anchor_recovery::RecoveryRecord {
                    l1_height: h,
                    l1_txid: [1; 32],
                    spent_keys: vec![r0],
                    new_anchor_keys: vec![b],
                    next_recovery_key: r0,
                    revoke_from_l1: 0,
                })
                .into_iter()
                .collect();
            (e.with_recoveries(&recs), genesis_key)
        };
        let (genesis, g) = epochs(None);
        let mut idx = AnchorIndex::with_epochs(BTreeMap::new(), genesis);
        let honest = AnchorRecord {
            signer: g,
            ..rec(8, 1, 120, 9)
        };
        let by_b = AnchorRecord {
            signer: b,
            ..rec(8, 2, 110, 1)
        };
        let by_a = AnchorRecord {
            signer: a,
            ..rec(9, 3, 100, 1)
        };
        assert!(idx.insert(honest));
        assert!(!idx.insert(by_b), "B is not authorized yet");
        assert!(!idx.insert(by_a), "never authorized");
        assert!(!idx.insert(honest), "duplicate");
        assert_eq!(idx.anchor_at(8).unwrap().signer, g);
        // A recovery at L1 100 hands over to B: the genesis key's anchor at L1 120 no longer
        // counts, and B's earlier anchor at L1 110 now wins.
        let (rotated, _) = epochs(Some(100));
        assert!(idx.set_epochs(rotated.clone()));
        assert_eq!(idx.anchor_at(8).unwrap().signer, b);
        assert!(idx.anchor_at(9).is_none());
        assert!(!idx.set_epochs(rotated), "same epochs: no change");
    }

    #[test]
    fn quarantined_anchors_are_not_enforced() {
        let mut idx = AnchorIndex::new(BTreeMap::from([(4, [5; 32])]));
        idx.insert(rec(8, 1, 120, 9));
        idx.insert(rec(4, 6, 100, 7));
        assert!(idx.check(8, &[2; 32]).is_err());
        assert!(idx.quarantine([9; 32]));
        assert!(!idx.quarantine([9; 32]));
        assert!(idx.is_quarantined(&[9; 32]));
        assert!(idx.check(8, &[2; 32]).is_ok(), "quarantined: not enforced");
        assert!(idx.expected(8).is_some(), "still known");
        assert!(idx.expected_enforced(8).is_none());
        assert_eq!(idx.quarantined_anchors().count(), 1);
        // A quarantined anchor neither counts as anchored nor protects a Peg-Out.
        assert_eq!(idx.latest_anchored_height(), Some(4));
        assert_eq!(idx.first_anchor_from(5).map(|a| a.l2_height), None);
        assert_eq!(idx.first_anchor_from(1).map(|a| a.l2_height), Some(4));
        // Checkpoints are never quarantined.
        idx.quarantine([7; 32]);
        assert!(idx.check(4, &[6; 32]).is_err());
    }

    #[test]
    fn checkpoint_parsing() {
        let hash = "ab".repeat(32);
        assert_eq!(
            parse_checkpoint(&format!("42:{hash}")).unwrap(),
            (42, [0xab; 32])
        );
        assert!(parse_checkpoint(&format!("0:{hash}")).is_err());
        assert!(parse_checkpoint("42").is_err());
        assert!(parse_checkpoint("42:abcd").is_err());
    }
}
