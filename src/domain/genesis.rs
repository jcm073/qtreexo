//! Network genesis: the single source of truth every node of one network must share
//! (chain id, Bitcoin L1 network, genesis committee with PeerIds, Peg-In vaults).
//!
//! `genesis_hash` covers the canonical postcard encoding, not the file bytes, so formatting
//! or key order of the JSON file never changes a network's identity.

use crate::domain::crypto::{Hash256, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{CommitteeConfig, CommitteeEpoch, CommitteeMember};
use crate::domain::rotation::RotationParams;
use serde::{Deserialize, Serialize};

/// Maximum number of Peg-In vaults a genesis may declare. Vault rotation (`VaultUpdate`,
/// with transition windows) comes later; until then a network has exactly one vault or none.
pub const MAX_GENESIS_VAULTS: usize = 1;

/// Maximum length of a Bitcoin address string (bech32m P2TR/P2MR fit well within it).
pub const MAX_VAULT_ADDRESS_LEN: usize = 128;

/// Maximum length of the Bitcoin L1 network name (`mainnet|testnet|testnet4|signet|regtest`).
pub const MAX_BTC_NETWORK_LEN: usize = 16;

/// Bitcoin L1 Peg-In vault: deposits to this address mint L2 coins. Part of consensus, since
/// every node checks a block's Peg-Ins against it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisVault {
    pub address: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Genesis {
    pub chain_id: u32,
    pub btc_network: String,
    /// Unix seconds; informational identity salt (two networks with the same committee and
    /// chain id but different launch times are different networks).
    pub timestamp: u64,
    pub committee: Vec<CommitteeMember>,
    pub vaults: Vec<GenesisVault>,
    /// Committee rotation rules of this network (activation delay, optional change limit).
    pub rotation: RotationParams,
}

impl Genesis {
    /// Structural rules (independent of the Bitcoin address encoding, which adapters check).
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.committee.is_empty() {
            return Err(DomainError::InvalidGenesis("committee is empty"));
        }
        if self.committee.iter().any(|m| m.p2p_peer_id.is_empty()) {
            return Err(DomainError::InvalidGenesis(
                "every committee member needs a PeerId",
            ));
        }
        self.committee_epoch()?;
        self.rotation.validate()?;
        if self.btc_network.is_empty() || self.btc_network.len() > MAX_BTC_NETWORK_LEN {
            return Err(DomainError::InvalidGenesis("invalid btc_network"));
        }
        if self.vaults.len() > MAX_GENESIS_VAULTS {
            return Err(DomainError::InvalidGenesis(
                "at most one Peg-In vault is supported",
            ));
        }
        if self
            .vaults
            .iter()
            .any(|v| v.address.is_empty() || v.address.len() > MAX_VAULT_ADDRESS_LEN)
        {
            return Err(DomainError::InvalidGenesis("invalid vault address"));
        }
        Ok(())
    }

    /// Identity of the network: BLAKE3 over the canonical postcard encoding.
    pub fn genesis_hash(&self) -> Result<Hash256, DomainError> {
        let bytes = postcard::to_allocvec(self)
            .map_err(|e| DomainError::SerializationError(e.to_string()))?;
        Ok(hash::genesis(&bytes))
    }

    /// Committee epoch 0, active from block 1.
    pub fn committee_epoch(&self) -> Result<CommitteeEpoch, DomainError> {
        CommitteeEpoch::new(0, 1, self.committee.clone())
    }

    /// Committee in force from block 1, bound to this genesis' chain id.
    pub fn committee_config(&self) -> Result<CommitteeConfig, DomainError> {
        CommitteeConfig::from_epoch(self.chain_id, self.committee_epoch()?)
    }

    /// The vault in force (R1: the single genesis vault, if any).
    pub fn vault_address(&self) -> Option<&str> {
        self.vaults.first().map(|v| v.address.as_str())
    }
}
