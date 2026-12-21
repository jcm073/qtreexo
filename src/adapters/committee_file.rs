//! JSON encodings for committee rotation: the schedule served by `GET /committee` and the
//! update proposal file passed between operators (`qtreexo committee propose|pop|approve|
//! submit`). Keys are hex, PeerIds base58, like `genesis.json`.

use crate::adapters::genesis_file::GenesisMemberJson;
use crate::domain::crypto::{Hash256, MlDsaPublicKey, MlDsaSignature};
use crate::domain::model::{CommitteeConfig, CommitteeEpoch, CommitteeMember};
use crate::domain::rotation::{
    CommitteeApproval, CommitteeSchedule, CommitteeUpdate, PossessionProof,
};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CommitteeFileError {
    #[error("malformed committee JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid committee data: {0}")]
    Invalid(String),
}

fn invalid(msg: impl Into<String>) -> CommitteeFileError {
    CommitteeFileError::Invalid(msg.into())
}

fn hex32(s: &str, what: &str) -> Result<Hash256, CommitteeFileError> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid(format!("{what} must be 32-byte hex")))
}

fn parse_chain_id(s: &str) -> Result<u32, CommitteeFileError> {
    let digits = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("chain_id '{s}' must be 0x-prefixed hex")))?;
    u32::from_str_radix(digits, 16).map_err(|e| invalid(format!("chain_id: {e}")))
}

pub fn member_to_json(m: &CommitteeMember) -> GenesisMemberJson {
    GenesisMemberJson {
        ml_dsa_pk: hex::encode(m.ml_dsa_pk.as_bytes()),
        peer_id: PeerId::from_bytes(&m.p2p_peer_id)
            .map(|p| p.to_base58())
            .unwrap_or_default(),
    }
}

pub fn member_from_json(m: &GenesisMemberJson) -> Result<CommitteeMember, CommitteeFileError> {
    let pk = hex::decode(&m.ml_dsa_pk).map_err(|e| invalid(format!("ml_dsa_pk: {e}")))?;
    let peer = PeerId::from_str(&m.peer_id).map_err(|e| invalid(format!("peer_id: {e}")))?;
    Ok(CommitteeMember {
        ml_dsa_pk: MlDsaPublicKey::from_bytes(&pk)
            .map_err(|e| invalid(format!("ml_dsa_pk: {e}")))?,
        p2p_peer_id: peer.to_bytes(),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommitteeEpochJson {
    pub epoch: u32,
    pub activation_height: u64,
    pub quorum_threshold: usize,
    pub committee_hash: String,
    pub members: Vec<GenesisMemberJson>,
}

impl CommitteeEpochJson {
    pub fn from_config(c: &CommitteeConfig) -> Self {
        let e = c.epoch();
        Self {
            epoch: e.epoch,
            activation_height: e.activation_height,
            quorum_threshold: e.quorum_threshold,
            committee_hash: hex::encode(c.committee_hash),
            members: e.members.iter().map(member_to_json).collect(),
        }
    }

    /// Rebuilds the committee and checks the stated `committee_hash`.
    pub fn to_config(&self, chain_id: u32) -> Result<CommitteeConfig, CommitteeFileError> {
        let members = self
            .members
            .iter()
            .map(member_from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let epoch = CommitteeEpoch::new(self.epoch, self.activation_height, members)
            .map_err(|e| invalid(e.to_string()))?;
        let config =
            CommitteeConfig::from_epoch(chain_id, epoch).map_err(|e| invalid(e.to_string()))?;
        if hex::encode(config.committee_hash) != self.committee_hash {
            return Err(invalid(
                "committee_hash does not match the listed committee",
            ));
        }
        Ok(config)
    }
}

/// `GET /committee`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitteeScheduleJson {
    pub chain_id: String,
    pub tip_height: u64,
    /// Epoch signing the next block.
    pub current_epoch: u32,
    /// Epoch scheduled but not active yet.
    pub pending_epoch: Option<u32>,
    pub epochs: Vec<CommitteeEpochJson>,
    /// Approved update waiting in this node's pool (`new_epoch`), if any.
    pub pooled_update_epoch: Option<u32>,
}

impl CommitteeScheduleJson {
    pub fn new(
        chain_id: u32,
        tip_height: u64,
        schedule: &CommitteeSchedule,
        pooled_update_epoch: Option<u32>,
    ) -> Self {
        let next = tip_height.saturating_add(1);
        let current = schedule.at(next).epoch().epoch;
        let latest = schedule.latest().epoch().epoch;
        Self {
            chain_id: format!("{chain_id:#010x}"),
            tip_height,
            current_epoch: current,
            pending_epoch: (latest != current).then_some(latest),
            epochs: schedule
                .epochs()
                .iter()
                .map(CommitteeEpochJson::from_config)
                .collect(),
            pooled_update_epoch,
        }
    }

    /// The most recent epoch (the parent of the next update).
    pub fn latest(&self) -> Result<&CommitteeEpochJson, CommitteeFileError> {
        self.epochs
            .iter()
            .max_by_key(|e| e.epoch)
            .ok_or_else(|| invalid("empty committee schedule"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PossessionProofJson {
    pub member_index: u16,
    pub ml_dsa_signature: String,
    pub p2p_public_key: String,
    pub p2p_signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalJson {
    pub validator_index: u16,
    pub signature: String,
}

/// Update proposal file: the update plus its parent committee, so every operator can check
/// and sign it offline.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommitteeUpdateJson {
    pub chain_id: String,
    /// Committee in force when the update is included (approvals come from it).
    pub parent: CommitteeEpochJson,
    pub new_epoch: u32,
    pub valid_until_height: u64,
    pub members: Vec<GenesisMemberJson>,
    #[serde(default)]
    pub possession_proofs: Vec<PossessionProofJson>,
    #[serde(default)]
    pub approvals: Vec<ApprovalJson>,
}

fn sig(s: &str, what: &str) -> Result<MlDsaSignature, CommitteeFileError> {
    let bytes = hex::decode(s).map_err(|e| invalid(format!("{what}: {e}")))?;
    MlDsaSignature::from_bytes(&bytes).map_err(|e| invalid(format!("{what}: {e}")))
}

impl CommitteeUpdateJson {
    pub fn new(chain_id: u32, parent: &CommitteeConfig, update: &CommitteeUpdate) -> Self {
        Self {
            chain_id: format!("{chain_id:#010x}"),
            parent: CommitteeEpochJson::from_config(parent),
            new_epoch: update.new_epoch,
            valid_until_height: update.valid_until_height,
            members: update.members.iter().map(member_to_json).collect(),
            possession_proofs: update
                .possession_proofs
                .iter()
                .map(|p| PossessionProofJson {
                    member_index: p.member_index,
                    ml_dsa_signature: hex::encode(p.ml_dsa_signature.as_bytes()),
                    p2p_public_key: hex::encode(&p.p2p_public_key),
                    p2p_signature: hex::encode(&p.p2p_signature),
                })
                .collect(),
            approvals: update
                .approvals
                .iter()
                .map(|a| ApprovalJson {
                    validator_index: a.validator_index,
                    signature: hex::encode(a.signature.as_bytes()),
                })
                .collect(),
        }
    }

    /// `(chain id, parent committee, update)`; the update's activation height is 0 until a
    /// block builder includes it.
    pub fn decode(&self) -> Result<(u32, CommitteeConfig, CommitteeUpdate), CommitteeFileError> {
        let chain_id = parse_chain_id(&self.chain_id)?;
        let parent = self.parent.to_config(chain_id)?;
        let members = self
            .members
            .iter()
            .map(member_from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let possession_proofs = self
            .possession_proofs
            .iter()
            .map(|p| {
                Ok(PossessionProof {
                    member_index: p.member_index,
                    ml_dsa_signature: sig(&p.ml_dsa_signature, "possession ml_dsa_signature")?,
                    p2p_public_key: hex::decode(&p.p2p_public_key)
                        .map_err(|e| invalid(format!("p2p_public_key: {e}")))?,
                    p2p_signature: hex::decode(&p.p2p_signature)
                        .map_err(|e| invalid(format!("p2p_signature: {e}")))?,
                })
            })
            .collect::<Result<Vec<_>, CommitteeFileError>>()?;
        let approvals = self
            .approvals
            .iter()
            .map(|a| {
                Ok(CommitteeApproval {
                    validator_index: a.validator_index,
                    signature: sig(&a.signature, "approval signature")?,
                })
            })
            .collect::<Result<Vec<_>, CommitteeFileError>>()?;
        Ok((
            chain_id,
            parent,
            CommitteeUpdate {
                new_epoch: self.new_epoch,
                activation_height: 0,
                valid_until_height: self.valid_until_height,
                members,
                possession_proofs,
                approvals,
            },
        ))
    }
}

/// Parent committee hash in a proposal (also checked by `decode`).
pub fn parent_hash(json: &CommitteeUpdateJson) -> Result<Hash256, CommitteeFileError> {
    hex32(&json.parent.committee_hash, "parent.committee_hash")
}
