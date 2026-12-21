//! JSON encodings for Peg-In vault rotation (COMMITTEE_ROTATION.md §10): the vaults served by
//! `GET /vaults` and the update proposal file passed between signers (`qtreexo vault propose|
//! pop|sign-current|approve|submit`). Keys and signatures are hex, like `genesis.json`.

use crate::adapters::bitcoin_taproot::{BitcoinNetwork, vault_address};
use crate::adapters::committee_file::{ApprovalJson, CommitteeEpochJson};
use crate::adapters::genesis_file::GenesisVaultJson;
use crate::adapters::node_actor::VaultsSnapshot;
use crate::domain::crypto::{Hash256, MlDsaSignature};
use crate::domain::model::CommitteeConfig;
use crate::domain::rotation::CommitteeApproval;
use crate::domain::vault::{
    VaultDescriptor, VaultRotationParams, VaultUpdate, VaultUpdateKind, VaultWindow,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultFileError {
    #[error("malformed vault JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid vault data: {0}")]
    Invalid(String),
}

fn invalid(msg: impl Into<String>) -> VaultFileError {
    VaultFileError::Invalid(msg.into())
}

fn hex32(s: &str, what: &str) -> Result<Hash256, VaultFileError> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid(format!("{what} must be 32-byte hex")))
}

fn hex_opt(s: &Option<String>, what: &str) -> Result<Option<Vec<u8>>, VaultFileError> {
    s.as_deref()
        .map(|h| hex::decode(h).map_err(|e| invalid(format!("{what}: {e}"))))
        .transpose()
}

fn parse_chain_id(s: &str) -> Result<u32, VaultFileError> {
    let digits = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("chain_id '{s}' must be 0x-prefixed hex")))?;
    u32::from_str_radix(digits, 16).map_err(|e| invalid(format!("chain_id: {e}")))
}

fn network(s: &str) -> Result<BitcoinNetwork, VaultFileError> {
    BitcoinNetwork::from_str(s).map_err(|e| invalid(format!("btc_network: {e}")))
}

fn kind_str(kind: VaultUpdateKind) -> &'static str {
    match kind {
        VaultUpdateKind::Normal => "normal",
        VaultUpdateKind::Emergency => "emergency",
    }
}

pub fn parse_kind(s: &str) -> Result<VaultUpdateKind, VaultFileError> {
    match s {
        "normal" => Ok(VaultUpdateKind::Normal),
        "emergency" => Ok(VaultUpdateKind::Emergency),
        other => Err(invalid(format!(
            "kind '{other}' must be normal or emergency"
        ))),
    }
}

/// One vault of `GET /vaults`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultEntryJson {
    pub seq: u32,
    /// `pending` (not accepting yet), `active`, `draining` (replaced, still accepting) or
    /// `closed`, judged at the next L1 height.
    pub status: String,
    pub descriptor: GenesisVaultJson,
    pub inclusion_height: u64,
    /// Deposits confirmed at L1 heights in `[start_l1, end_l1)` are minted.
    pub start_l1: u64,
    pub end_l1: Option<u64>,
}

/// Summary of the update waiting in a node's pool.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PooledVaultUpdateJson {
    pub kind: String,
    pub new_address: String,
    pub valid_until_height: u64,
}

/// `GET /vaults`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultsJson {
    pub chain_id: String,
    pub btc_network: String,
    pub tip_height: u64,
    pub l1_anchor_height: u64,
    /// Address to deposit to now; `null` while no vault accepts deposits.
    pub deposit_address: Option<String>,
    /// Deposits to `deposit_address` are accepted below this L1 height (`null`: no end yet).
    pub deposit_end_l1: Option<u64>,
    /// A replacement is pending or draining.
    pub busy: bool,
    /// What a new vault update must be signed for.
    pub vault_state_hash: String,
    /// Committee whose quorum approves an update included in the next block.
    pub approving_committee_hash: String,
    pub grace_l1_blocks: u64,
    pub emergency_delay_l1_blocks: u64,
    pub vaults: Vec<VaultEntryJson>,
    pub pooled_update: Option<PooledVaultUpdateJson>,
}

fn status(w: &VaultWindow, next_l1: u64, has_successor: bool) -> &'static str {
    if w.epoch.start_l1 > next_l1 {
        "pending"
    } else if w.end_l1.is_some_and(|end| end <= next_l1) {
        "closed"
    } else if has_successor {
        "draining"
    } else {
        "active"
    }
}

impl VaultsJson {
    pub fn new(chain_id: u32, snap: &VaultsSnapshot) -> Result<Self, VaultFileError> {
        let btc_network = snap.btc_network;
        let next_l1 = snap.l1_anchor_height.saturating_add(1);
        let addr =
            |d: &VaultDescriptor| vault_address(d, btc_network).map_err(|e| invalid(e.to_string()));
        let n = snap.windows.len();
        let vaults = snap
            .windows
            .iter()
            .enumerate()
            .map(|(i, w)| {
                Ok(VaultEntryJson {
                    seq: w.epoch.seq,
                    status: status(w, next_l1, i + 1 < n).to_string(),
                    descriptor: GenesisVaultJson::from_descriptor(&w.epoch.descriptor, btc_network)
                        .map_err(|e| invalid(e.to_string()))?,
                    inclusion_height: w.epoch.inclusion_height,
                    start_l1: w.epoch.start_l1,
                    end_l1: w.end_l1,
                })
            })
            .collect::<Result<Vec<_>, VaultFileError>>()?;
        Ok(Self {
            chain_id: format!("{chain_id:#010x}"),
            btc_network: btc_network.name().to_string(),
            tip_height: snap.tip_height,
            l1_anchor_height: snap.l1_anchor_height,
            deposit_address: snap
                .deposit_vault
                .as_ref()
                .map(|w| addr(&w.epoch.descriptor))
                .transpose()?,
            deposit_end_l1: snap.deposit_vault.as_ref().and_then(|w| w.end_l1),
            busy: snap.busy,
            vault_state_hash: hex::encode(snap.state_hash),
            approving_committee_hash: hex::encode(snap.approving_committee_hash),
            grace_l1_blocks: snap.params.grace_l1_blocks,
            emergency_delay_l1_blocks: snap.params.emergency_delay_l1_blocks,
            vaults,
            pooled_update: snap
                .pending_update
                .as_ref()
                .map(|u| {
                    Ok::<_, VaultFileError>(PooledVaultUpdateJson {
                        kind: kind_str(u.kind).to_string(),
                        new_address: addr(&u.new_vault)?,
                        valid_until_height: u.valid_until_height,
                    })
                })
                .transpose()?,
        })
    }

    /// The vault in force (latest), which a normal update replaces.
    pub fn current_vault(&self) -> Option<&GenesisVaultJson> {
        self.vaults.last().map(|v| &v.descriptor)
    }

    pub fn params(&self) -> VaultRotationParams {
        VaultRotationParams {
            grace_l1_blocks: self.grace_l1_blocks,
            emergency_delay_l1_blocks: self.emergency_delay_l1_blocks,
        }
    }
}

/// Vault update proposal file: the update plus everything a signer needs to check and sign it
/// offline (approving committee, current vault, vault state).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultUpdateJson {
    pub chain_id: String,
    pub btc_network: String,
    /// `normal` or `emergency`.
    pub kind: String,
    /// Committee in force when the update is included (approvals come from it).
    pub approving_committee: CommitteeEpochJson,
    /// Vault state the update replaces (`GET /vaults` `vault_state_hash`).
    pub vault_state_hash: String,
    /// Vault in force (consents on the normal path); `null` for a network's first vault.
    pub current_vault: Option<GenesisVaultJson>,
    pub new_vault: GenesisVaultJson,
    pub valid_until_height: u64,
    #[serde(default)]
    pub approvals: Vec<ApprovalJson>,
    #[serde(default)]
    pub current_vault_sig: Option<String>,
    #[serde(default)]
    pub new_internal_pop: Option<String>,
    #[serde(default)]
    pub new_recovery_pop: Option<String>,
}

/// A decoded proposal.
pub struct VaultProposal {
    pub chain_id: u32,
    pub btc_network: BitcoinNetwork,
    pub committee: CommitteeConfig,
    pub vault_state_hash: Hash256,
    pub current_vault: Option<VaultDescriptor>,
    pub update: VaultUpdate,
}

impl VaultUpdateJson {
    pub fn encode(p: &VaultProposal) -> Result<Self, VaultFileError> {
        let net = p.btc_network;
        let vault_json = |d: &VaultDescriptor| {
            GenesisVaultJson::from_descriptor(d, net).map_err(|e| invalid(e.to_string()))
        };
        Ok(Self {
            chain_id: format!("{:#010x}", p.chain_id),
            btc_network: net.name().to_string(),
            kind: kind_str(p.update.kind).to_string(),
            approving_committee: CommitteeEpochJson::from_config(&p.committee),
            vault_state_hash: hex::encode(p.vault_state_hash),
            current_vault: p.current_vault.as_ref().map(vault_json).transpose()?,
            new_vault: vault_json(&p.update.new_vault)?,
            valid_until_height: p.update.valid_until_height,
            approvals: p
                .update
                .approvals
                .iter()
                .map(|a| ApprovalJson {
                    validator_index: a.validator_index,
                    signature: hex::encode(a.signature.as_bytes()),
                })
                .collect(),
            current_vault_sig: p.update.current_vault_sig.as_ref().map(hex::encode),
            new_internal_pop: (!p.update.new_internal_pop.is_empty())
                .then(|| hex::encode(&p.update.new_internal_pop)),
            new_recovery_pop: (!p.update.new_recovery_pop.is_empty())
                .then(|| hex::encode(&p.update.new_recovery_pop)),
        })
    }

    pub fn decode(&self) -> Result<VaultProposal, VaultFileError> {
        let chain_id = parse_chain_id(&self.chain_id)?;
        let btc_network = network(&self.btc_network)?;
        let committee = self
            .approving_committee
            .to_config(chain_id)
            .map_err(|e| invalid(e.to_string()))?;
        let descriptor = |v: &GenesisVaultJson, what: &str| {
            v.to_descriptor(btc_network)
                .map_err(|e| invalid(format!("{what}: {e}")))
        };
        let approvals = self
            .approvals
            .iter()
            .map(|a| {
                let bytes =
                    hex::decode(&a.signature).map_err(|e| invalid(format!("approval: {e}")))?;
                Ok(CommitteeApproval {
                    validator_index: a.validator_index,
                    signature: MlDsaSignature::from_bytes(&bytes)
                        .map_err(|e| invalid(format!("approval: {e}")))?,
                })
            })
            .collect::<Result<Vec<_>, VaultFileError>>()?;
        Ok(VaultProposal {
            chain_id,
            btc_network,
            committee,
            vault_state_hash: hex32(&self.vault_state_hash, "vault_state_hash")?,
            current_vault: self
                .current_vault
                .as_ref()
                .map(|v| descriptor(v, "current_vault"))
                .transpose()?,
            update: VaultUpdate {
                kind: parse_kind(&self.kind)?,
                new_vault: descriptor(&self.new_vault, "new_vault")?,
                valid_until_height: self.valid_until_height,
                approvals,
                current_vault_sig: hex_opt(&self.current_vault_sig, "current_vault_sig")?,
                new_internal_pop: hex_opt(&self.new_internal_pop, "new_internal_pop")?
                    .unwrap_or_default(),
                new_recovery_pop: hex_opt(&self.new_recovery_pop, "new_recovery_pop")?
                    .unwrap_or_default(),
            },
        })
    }
}
