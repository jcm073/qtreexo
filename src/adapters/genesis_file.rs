//! `genesis.json`: the operator-facing encoding of [`Genesis`].
//!
//! Keys are human-readable (ML-DSA public keys in hex, PeerIds in base58, chain id in hex);
//! the network identity is [`Genesis::genesis_hash`] over the canonical domain encoding, so
//! whitespace or key order in the file never matters.

use crate::adapters::bitcoin_taproot::{BitcoinNetwork, vault_address};
use crate::domain::anchor::{
    AnchoringParams, DEFAULT_ANCHOR_MAX_GAP_BLOCKS, RecoveryParams, SignerPolicy,
};
use crate::domain::anchor_recovery::DEFAULT_MAX_REVOKE_L1_BLOCKS;
use crate::domain::crypto::MlDsaPublicKey;
use crate::domain::genesis::Genesis;
use crate::domain::model::CommitteeMember;
use crate::domain::rotation::{DEFAULT_ACTIVATION_DELAY, RotationParams};
use crate::domain::vault::{
    DEFAULT_EMERGENCY_DELAY_L1_BLOCKS, DEFAULT_GRACE_L1_BLOCKS, VaultDescriptor,
    VaultRotationParams,
};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::str::FromStr;
use thiserror::Error;

/// Upper bound on a genesis file (32 members × ~4 KB of hex keys, with ample headroom).
const MAX_GENESIS_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Error)]
pub enum GenesisFileError {
    #[error("cannot read genesis file {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("genesis file {0} exceeds {MAX_GENESIS_FILE_BYTES} bytes")]
    TooLarge(String),
    #[error("malformed genesis JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid genesis: {0}")]
    Invalid(String),
}

fn invalid(msg: impl Into<String>) -> GenesisFileError {
    GenesisFileError::Invalid(msg.into())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisMemberJson {
    /// ML-DSA-65 public key, hex (1952 bytes).
    pub ml_dsa_pk: String,
    /// libp2p PeerId, base58 (`12D3Koo…`).
    pub peer_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisVaultJson {
    /// x-only secp256k1 key of the cooperative path, hex.
    pub internal_key: String,
    /// x-only secp256k1 key of the Forced Exit leaf, hex.
    pub recovery_key: String,
    /// CSV timelock of the Forced Exit leaf, in Bitcoin blocks.
    pub timelock_blocks: u16,
    /// Derived P2TR address on `btc_network`. Informational: written by `genesis init` and,
    /// when present, it must match the descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

impl GenesisVaultJson {
    pub fn from_descriptor(
        d: &VaultDescriptor,
        network: BitcoinNetwork,
    ) -> Result<Self, GenesisFileError> {
        Ok(Self {
            internal_key: hex::encode(d.internal_key),
            recovery_key: hex::encode(d.recovery_key),
            timelock_blocks: d.timelock_blocks,
            address: Some(vault_address(d, network).map_err(|e| invalid(e.to_string()))?),
        })
    }

    pub fn to_descriptor(
        &self,
        network: BitcoinNetwork,
    ) -> Result<VaultDescriptor, GenesisFileError> {
        let key = |name: &str, h: &str| -> Result<[u8; 32], GenesisFileError> {
            hex::decode(h)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| invalid(format!("{name} must be 32 bytes of hex")))
        };
        let d = VaultDescriptor {
            internal_key: key("internal_key", &self.internal_key)?,
            recovery_key: key("recovery_key", &self.recovery_key)?,
            timelock_blocks: self.timelock_blocks,
        };
        d.validate().map_err(|e| invalid(e.to_string()))?;
        if let Some(addr) = &self.address {
            let derived = vault_address(&d, network).map_err(|e| invalid(e.to_string()))?;
            if addr.trim() != derived {
                return Err(invalid(format!(
                    "address {addr} does not match the descriptor (derived {derived})"
                )));
            }
        }
        Ok(d)
    }
}

/// Vault replacement windows (`vault_rotation` section; optional, defaults below).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisVaultRotationJson {
    #[serde(default = "default_grace")]
    pub grace_l1_blocks: u64,
    #[serde(default = "default_emergency_delay")]
    pub emergency_delay_l1_blocks: u64,
}

fn default_grace() -> u64 {
    DEFAULT_GRACE_L1_BLOCKS
}

fn default_emergency_delay() -> u64 {
    DEFAULT_EMERGENCY_DELAY_L1_BLOCKS
}

impl Default for GenesisVaultRotationJson {
    fn default() -> Self {
        Self {
            grace_l1_blocks: DEFAULT_GRACE_L1_BLOCKS,
            emergency_delay_l1_blocks: DEFAULT_EMERGENCY_DELAY_L1_BLOCKS,
        }
    }
}

/// L1 anchoring authority (`anchoring` section; optional: no signers = anchors not enforced).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisAnchoringJson {
    /// m-of-n anchor signers (R8): an anchor spends an output of their `multi_a` script.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signers: Option<GenesisSignersJson>,
    /// Warn when the newest anchored height lags the tip by more than this (monitoring only).
    #[serde(default = "default_max_gap")]
    pub max_gap_blocks: u64,
    /// Cold m-of-n quorum that replaces the anchor signers on Bitcoin (R7; required with them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<GenesisRecoveryJson>,
}

/// `anchoring.signers` section.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisSignersJson {
    /// x-only secp256k1 keys (hex) of the anchor signers, in script order (1..=5).
    pub keys: Vec<String>,
    /// Signatures an anchor needs (1..=keys).
    pub threshold: u8,
    /// Derived P2TR address of the signers' script on `btc_network` (fund it so the Bridge
    /// can anchor). Informational: written by `genesis init`; must match when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// `anchoring.recovery` section.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisRecoveryJson {
    /// x-only secp256k1 keys (hex) of the recovery custodians (1..=5).
    pub keys: Vec<String>,
    /// Signatures required (1..=keys).
    pub threshold: u8,
    /// How far back (Bitcoin blocks) a recovery may revoke anchors (default 4032).
    #[serde(default = "default_max_revoke")]
    pub max_revoke_l1_blocks: u64,
    /// Derived P2TR address of the recovery script on `btc_network` (fund it so a recovery
    /// can be published). Informational: written by `genesis init`; must match when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// P2TR address of an m-of-n quorum script (anchor signers or recovery custodians).
fn policy_address(p: &SignerPolicy, network: BitcoinNetwork) -> Result<String, GenesisFileError> {
    let script = p.script_pubkey().map_err(|e| invalid(e.to_string()))?;
    bitcoin::Address::from_script(&script, network.to_bitcoin_network())
        .map(|a| a.to_string())
        .map_err(|e| invalid(e.to_string()))
}

/// Checks an informational `address` field against the quorum it must belong to.
fn check_address(
    field: &str,
    stated: Option<&String>,
    policy: &SignerPolicy,
    network: BitcoinNetwork,
) -> Result<(), GenesisFileError> {
    let Some(addr) = stated else {
        return Ok(());
    };
    if let Some(why) = policy.fault() {
        return Err(invalid(format!("{field}: the quorum {}", why.as_str())));
    }
    let derived = policy_address(policy, network)?;
    if addr.trim() != derived {
        return Err(invalid(format!(
            "{field} {addr} does not match the keys (derived {derived})"
        )));
    }
    Ok(())
}

fn default_max_gap() -> u64 {
    DEFAULT_ANCHOR_MAX_GAP_BLOCKS
}

fn default_max_revoke() -> u64 {
    DEFAULT_MAX_REVOKE_L1_BLOCKS
}

fn parse_x_only_list(keys: &[String], field: &str) -> Result<Vec<[u8; 32]>, GenesisFileError> {
    keys.iter()
        .enumerate()
        .map(|(i, k)| {
            hex::decode(k.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| invalid(format!("{field}[{i}] must be 32 bytes of hex")))
        })
        .collect()
}

impl Default for GenesisAnchoringJson {
    fn default() -> Self {
        Self {
            signers: None,
            max_gap_blocks: DEFAULT_ANCHOR_MAX_GAP_BLOCKS,
            recovery: None,
        }
    }
}

/// Committee rotation rules (`rotation` section; optional, defaults below).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisRotationJson {
    /// Blocks between inclusion and activation of a committee update (default 64, min 16).
    #[serde(default = "default_activation_delay")]
    pub activation_delay: u64,
    /// Optional limit on member changes per update, on top of the safety floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_member_changes_per_update: Option<u32>,
}

fn default_activation_delay() -> u64 {
    DEFAULT_ACTIVATION_DELAY
}

impl Default for GenesisRotationJson {
    fn default() -> Self {
        Self {
            activation_delay: DEFAULT_ACTIVATION_DELAY,
            max_member_changes_per_update: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisJson {
    /// L2 chain id, `0x`-prefixed hex.
    pub chain_id: String,
    pub btc_network: String,
    pub timestamp: u64,
    pub committee: Vec<GenesisMemberJson>,
    #[serde(default)]
    pub vaults: Vec<GenesisVaultJson>,
    #[serde(default)]
    pub rotation: GenesisRotationJson,
    #[serde(default)]
    pub vault_rotation: GenesisVaultRotationJson,
    #[serde(default)]
    pub anchoring: GenesisAnchoringJson,
}

fn parse_chain_id_hex(s: &str) -> Result<u32, GenesisFileError> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| invalid(format!("chain_id '{s}' must be 0x-prefixed hex")))?;
    u32::from_str_radix(digits, 16).map_err(|e| invalid(format!("chain_id '{s}': {e}")))
}

impl GenesisJson {
    /// Decodes and fully validates the file representation into the domain genesis.
    pub fn to_genesis(&self) -> Result<Genesis, GenesisFileError> {
        let chain_id = parse_chain_id_hex(&self.chain_id)?;
        let network = BitcoinNetwork::from_str(&self.btc_network)
            .map_err(|e| invalid(format!("btc_network: {e}")))?;
        let mut committee = Vec::with_capacity(self.committee.len());
        for (i, m) in self.committee.iter().enumerate() {
            let pk_bytes = hex::decode(&m.ml_dsa_pk)
                .map_err(|e| invalid(format!("committee[{i}].ml_dsa_pk: {e}")))?;
            let ml_dsa_pk = MlDsaPublicKey::from_bytes(&pk_bytes)
                .map_err(|e| invalid(format!("committee[{i}].ml_dsa_pk: {e}")))?;
            let peer_id = PeerId::from_str(&m.peer_id)
                .map_err(|e| invalid(format!("committee[{i}].peer_id: {e}")))?;
            committee.push(CommitteeMember {
                ml_dsa_pk,
                p2p_peer_id: peer_id.to_bytes(),
            });
        }
        let mut vaults = Vec::with_capacity(self.vaults.len());
        for (i, v) in self.vaults.iter().enumerate() {
            vaults.push(
                v.to_descriptor(network)
                    .map_err(|e| invalid(format!("vaults[{i}]: {e}")))?,
            );
        }
        let signers = match &self.anchoring.signers {
            Some(s) => {
                let policy = SignerPolicy::new(
                    parse_x_only_list(&s.keys, "anchoring.signers.keys")?,
                    s.threshold,
                );
                check_address(
                    "anchoring.signers.address",
                    s.address.as_ref(),
                    &policy,
                    network,
                )?;
                Some(policy)
            }
            None => None,
        };
        let recovery = match &self.anchoring.recovery {
            Some(r) => {
                let params = RecoveryParams {
                    keys: parse_x_only_list(&r.keys, "anchoring.recovery.keys")?,
                    threshold: r.threshold,
                    max_revoke_l1_blocks: r.max_revoke_l1_blocks,
                };
                check_address(
                    "anchoring.recovery.address",
                    r.address.as_ref(),
                    &params.policy(),
                    network,
                )?;
                Some(params)
            }
            None => None,
        };
        let genesis = Genesis {
            chain_id,
            btc_network: self.btc_network.clone(),
            timestamp: self.timestamp,
            committee,
            vaults,
            rotation: RotationParams {
                activation_delay: self.rotation.activation_delay,
                max_member_changes_per_update: self.rotation.max_member_changes_per_update,
            },
            vault_rotation: VaultRotationParams {
                grace_l1_blocks: self.vault_rotation.grace_l1_blocks,
                emergency_delay_l1_blocks: self.vault_rotation.emergency_delay_l1_blocks,
            },
            anchoring: AnchoringParams {
                signers,
                max_gap_blocks: self.anchoring.max_gap_blocks,
                recovery,
            },
        };
        genesis.validate().map_err(|e| invalid(e.to_string()))?;
        Ok(genesis)
    }

    /// File representation of a domain genesis (`genesis init`).
    pub fn from_genesis(genesis: &Genesis) -> Result<Self, GenesisFileError> {
        let committee = genesis
            .committee
            .iter()
            .map(|m| {
                let peer_id = PeerId::from_bytes(&m.p2p_peer_id)
                    .map_err(|e| invalid(format!("committee PeerId: {e}")))?;
                Ok(GenesisMemberJson {
                    ml_dsa_pk: hex::encode(m.ml_dsa_pk.as_bytes()),
                    peer_id: peer_id.to_base58(),
                })
            })
            .collect::<Result<Vec<_>, GenesisFileError>>()?;
        let network = BitcoinNetwork::from_str(&genesis.btc_network)
            .map_err(|e| invalid(format!("btc_network: {e}")))?;
        Ok(Self {
            chain_id: format!("{:#010x}", genesis.chain_id),
            btc_network: genesis.btc_network.clone(),
            timestamp: genesis.timestamp,
            committee,
            vaults: genesis
                .vaults
                .iter()
                .map(|v| GenesisVaultJson::from_descriptor(v, network))
                .collect::<Result<Vec<_>, _>>()?,
            rotation: GenesisRotationJson {
                activation_delay: genesis.rotation.activation_delay,
                max_member_changes_per_update: genesis.rotation.max_member_changes_per_update,
            },
            vault_rotation: GenesisVaultRotationJson {
                grace_l1_blocks: genesis.vault_rotation.grace_l1_blocks,
                emergency_delay_l1_blocks: genesis.vault_rotation.emergency_delay_l1_blocks,
            },
            anchoring: GenesisAnchoringJson {
                signers: genesis
                    .anchoring
                    .signers
                    .as_ref()
                    .map(|p| {
                        Ok::<_, GenesisFileError>(GenesisSignersJson {
                            keys: p.keys.iter().map(hex::encode).collect(),
                            threshold: p.threshold,
                            address: Some(policy_address(p, network)?),
                        })
                    })
                    .transpose()?,
                max_gap_blocks: genesis.anchoring.max_gap_blocks,
                recovery: genesis
                    .anchoring
                    .recovery
                    .as_ref()
                    .map(|r| {
                        Ok::<_, GenesisFileError>(GenesisRecoveryJson {
                            keys: r.keys.iter().map(hex::encode).collect(),
                            threshold: r.threshold,
                            max_revoke_l1_blocks: r.max_revoke_l1_blocks,
                            address: Some(policy_address(&r.policy(), network)?),
                        })
                    })
                    .transpose()?,
            },
        })
    }
}

/// Parses and validates a genesis from JSON text.
pub fn parse_genesis_json(text: &str) -> Result<Genesis, GenesisFileError> {
    serde_json::from_str::<GenesisJson>(text)?.to_genesis()
}

/// Reads, parses and validates a `genesis.json` file.
pub fn load_genesis_file(path: &Path) -> Result<Genesis, GenesisFileError> {
    let io_err = |source| GenesisFileError::Io {
        path: path.display().to_string(),
        source,
    };
    let len = std::fs::metadata(path).map_err(io_err)?.len();
    if len > MAX_GENESIS_FILE_BYTES {
        return Err(GenesisFileError::TooLarge(path.display().to_string()));
    }
    let text = std::fs::read_to_string(path).map_err(io_err)?;
    parse_genesis_json(&text)
}

/// Pretty JSON for a validated genesis.
pub fn genesis_to_json(genesis: &Genesis) -> Result<String, GenesisFileError> {
    genesis.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(serde_json::to_string_pretty(&GenesisJson::from_genesis(
        genesis,
    )?)?)
}
