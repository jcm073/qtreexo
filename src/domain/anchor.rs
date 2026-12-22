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

use crate::domain::crypto::Hash256;
use crate::domain::error::DomainError;
use bitcoin::ScriptBuf;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
}

impl Default for AnchoringParams {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            max_gap_blocks: DEFAULT_ANCHOR_MAX_GAP_BLOCKS,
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
        Ok(())
    }

    /// Anchors are enforced on this network.
    pub fn enforced(&self) -> bool {
        !self.keys.is_empty()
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
}

impl AnchorIndex {
    pub fn new(checkpoints: BTreeMap<u64, Hash256>) -> Self {
        Self {
            anchors: BTreeMap::new(),
            checkpoints,
        }
    }

    /// Adds an observed anchor. Returns `true` when the index changed at its height (first
    /// anchor there, or one earlier than the current winner).
    pub fn insert(&mut self, record: AnchorRecord) -> bool {
        match self.anchors.get(&record.l2_height) {
            Some(current) if !record.precedes(current) => false,
            _ => {
                self.anchors.insert(record.l2_height, record);
                true
            }
        }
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

    /// Rejects a block at `height` whose hash contradicts the index.
    pub fn check(&self, height: u64, block_hash: &Hash256) -> Result<(), DomainError> {
        match self.expected(height) {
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

    /// First L1-anchored height `>= height` (the anchor protecting a block at `height`).
    pub fn first_anchor_from(&self, height: u64) -> Option<&AnchorRecord> {
        self.anchors.range(height..).next().map(|(_, a)| a)
    }

    /// Highest L2 height with an L1 anchor.
    pub fn latest_anchored_height(&self) -> Option<u64> {
        self.anchors.keys().next_back().copied()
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
            ..ok
        };
        assert!(no_gap.validate().is_err());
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
