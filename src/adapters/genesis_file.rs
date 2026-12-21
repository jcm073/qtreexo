//! `genesis.json`: the operator-facing encoding of [`Genesis`].
//!
//! Keys are human-readable (ML-DSA public keys in hex, PeerIds in base58, chain id in hex);
//! the network identity is [`Genesis::genesis_hash`] over the canonical domain encoding, so
//! whitespace or key order in the file never matters.

use crate::adapters::bitcoin_taproot::{BitcoinNetwork, parse_bitcoin_address_script};
use crate::domain::crypto::MlDsaPublicKey;
use crate::domain::genesis::{Genesis, GenesisVault};
use crate::domain::model::CommitteeMember;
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
    /// Bitcoin address of the Peg-In vault on `btc_network`.
    pub address: String,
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
            parse_bitcoin_address_script(&v.address, network)
                .map_err(|e| invalid(format!("vaults[{i}].address: {e}")))?;
            vaults.push(GenesisVault {
                address: v.address.clone(),
            });
        }
        let genesis = Genesis {
            chain_id,
            btc_network: self.btc_network.clone(),
            timestamp: self.timestamp,
            committee,
            vaults,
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
        Ok(Self {
            chain_id: format!("{:#010x}", genesis.chain_id),
            btc_network: genesis.btc_network.clone(),
            timestamp: genesis.timestamp,
            committee,
            vaults: genesis
                .vaults
                .iter()
                .map(|v| GenesisVaultJson {
                    address: v.address.clone(),
                })
                .collect(),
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
