//! Bitcoin L1 Peg-In vaults registered on-chain (COMMITTEE_ROTATION.md §10, R5).
//!
//! A vault is a [`VaultDescriptor`]; its Taproot `script_pubkey` is derived, never typed. The
//! genesis may declare the first vault and a [`VaultUpdate`] (carried in a block, bound by
//! `BlockHeader::vault_update_hash`) replaces it. Which vault a deposit must pay is decided by
//! the [`VaultSchedule`] at the deposit's **Bitcoin** height, so every node agrees without
//! consulting local configuration.

use crate::domain::crypto::{Hash256, hash};
use crate::domain::error::DomainError;
use crate::domain::model::CommitteeConfig;
use crate::domain::rotation::CommitteeApproval;
use bitcoin::ScriptBuf;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CSV, OP_DROP};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use bitcoin::taproot::{TaprootBuilder, TaprootSpendInfo};
use serde::{Deserialize, Serialize};

/// Lower bound on the Forced Exit CSV timelock of a vault (about one day of Bitcoin blocks).
pub const MIN_VAULT_TIMELOCK_BLOCKS: u16 = 144;
/// Default window in which the previous vault still accepts deposits (about one day).
pub const DEFAULT_GRACE_L1_BLOCKS: u64 = 144;
/// Lower bound on the grace window: one confirmation period (regtest networks use it).
pub const MIN_GRACE_L1_BLOCKS: u64 = 6;
/// Upper bound on the grace window (about four weeks).
pub const MAX_GRACE_L1_BLOCKS: u64 = 4_032;
/// Default delay before a vault replaced through the emergency path accepts deposits.
pub const DEFAULT_EMERGENCY_DELAY_L1_BLOCKS: u64 = 1_008;
/// Upper bound on the emergency delay (about one year).
pub const MAX_EMERGENCY_DELAY_L1_BLOCKS: u64 = 52_560;
/// BIP-340 signature length.
pub const SCHNORR_SIGNATURE_LEN: usize = 64;

/// Taproot Peg-In vault: key path for the custodians (`internal_key`), plus one escape leaf
/// `<timelock_blocks> OP_CSV OP_DROP <recovery_key> OP_CHECKSIG` (Forced Exit).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct VaultDescriptor {
    /// x-only secp256k1 key of the cooperative (key) path.
    pub internal_key: [u8; 32],
    /// x-only secp256k1 key of the escape leaf.
    pub recovery_key: [u8; 32],
    pub timelock_blocks: u16,
}

impl VaultDescriptor {
    fn x_only(bytes: &[u8; 32], what: &'static str) -> Result<XOnlyPublicKey, DomainError> {
        XOnlyPublicKey::from_slice(bytes).map_err(|_| DomainError::InvalidVaultDescriptor(what))
    }

    /// Structural rules: both keys are curve points, distinct, and the timelock is usable.
    pub fn validate(&self) -> Result<(), DomainError> {
        Self::x_only(&self.internal_key, "internal_key is not a valid x-only key")?;
        Self::x_only(&self.recovery_key, "recovery_key is not a valid x-only key")?;
        if self.internal_key == self.recovery_key {
            return Err(DomainError::InvalidVaultDescriptor(
                "internal_key and recovery_key must differ",
            ));
        }
        if self.timelock_blocks < MIN_VAULT_TIMELOCK_BLOCKS {
            return Err(DomainError::InvalidVaultDescriptor(
                "timelock_blocks must be at least 144",
            ));
        }
        Ok(())
    }

    /// The escape (Forced Exit) leaf script.
    pub fn escape_script(&self) -> Result<ScriptBuf, DomainError> {
        let recovery = Self::x_only(&self.recovery_key, "recovery_key is not a valid x-only key")?;
        Ok(bitcoin::blockdata::script::Builder::new()
            .push_int(i64::from(self.timelock_blocks))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&recovery)
            .push_opcode(OP_CHECKSIG)
            .into_script())
    }

    /// BIP-341 spend info (key path + escape leaf).
    pub fn spend_info(&self) -> Result<TaprootSpendInfo, DomainError> {
        let internal = Self::x_only(&self.internal_key, "internal_key is not a valid x-only key")?;
        let secp = Secp256k1::verification_only();
        TaprootBuilder::new()
            .add_leaf(0, self.escape_script()?)
            .map_err(|_| DomainError::InvalidVaultDescriptor("cannot build the escape leaf"))?
            .finalize(&secp, internal)
            .map_err(|_| DomainError::InvalidVaultDescriptor("incomplete taproot tree"))
    }

    /// The P2TR `script_pubkey` deposits must pay (independent of the Bitcoin network).
    pub fn script_pubkey(&self) -> Result<Vec<u8>, DomainError> {
        self.validate()?;
        Ok(ScriptBuf::new_p2tr_tweaked(self.spend_info()?.output_key()).into_bytes())
    }

    fn encode(&self) -> [u8; 66] {
        let mut buf = [0u8; 66];
        buf[0..32].copy_from_slice(&self.internal_key);
        buf[32..64].copy_from_slice(&self.recovery_key);
        buf[64..66].copy_from_slice(&self.timelock_blocks.to_le_bytes());
        buf
    }

    /// `vault_id`, scoped by the network.
    pub fn id(&self, chain_id: u32) -> Hash256 {
        let mut buf = [0u8; 4 + 66];
        buf[0..4].copy_from_slice(&chain_id.to_le_bytes());
        buf[4..].copy_from_slice(&self.encode());
        hash::vault_descriptor(&buf)
    }
}

/// Vault rotation windows of a network, fixed by the genesis (consensus), in Bitcoin blocks.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultRotationParams {
    /// After a replacement, the previous vault still accepts deposits for this many L1 blocks.
    pub grace_l1_blocks: u64,
    /// Emergency path: the new vault accepts deposits only this many L1 blocks after inclusion.
    pub emergency_delay_l1_blocks: u64,
}

impl Default for VaultRotationParams {
    fn default() -> Self {
        Self {
            grace_l1_blocks: DEFAULT_GRACE_L1_BLOCKS,
            emergency_delay_l1_blocks: DEFAULT_EMERGENCY_DELAY_L1_BLOCKS,
        }
    }
}

impl VaultRotationParams {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(MIN_GRACE_L1_BLOCKS..=MAX_GRACE_L1_BLOCKS).contains(&self.grace_l1_blocks) {
            return Err(DomainError::InvalidGenesis(
                "vault_rotation.grace_l1_blocks must be within 6..=4032",
            ));
        }
        if self.emergency_delay_l1_blocks < self.grace_l1_blocks
            || self.emergency_delay_l1_blocks > MAX_EMERGENCY_DELAY_L1_BLOCKS
        {
            return Err(DomainError::InvalidGenesis(
                "vault_rotation.emergency_delay_l1_blocks must be within grace_l1_blocks..=52560",
            ));
        }
        Ok(())
    }
}

/// Approval path of a vault replacement (§10.4).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum VaultUpdateKind {
    /// Committee quorum + consent of the current vault key; the new vault starts at once.
    Normal,
    /// Committee quorum only (current key lost or compromised); the new vault starts after
    /// `emergency_delay_l1_blocks`.
    Emergency,
}

impl VaultUpdateKind {
    fn tag(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Emergency => 1,
        }
    }
}

/// Role of a new vault key in its possession proof (bound into the digest, so a proof made
/// for one role is useless for the other).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultKeyRole {
    Internal,
    Recovery,
}

impl VaultKeyRole {
    fn tag(self) -> u8 {
        match self {
            Self::Internal => 0,
            Self::Recovery => 1,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultUpdate {
    pub kind: VaultUpdateKind,
    pub new_vault: VaultDescriptor,
    /// Highest L2 height at which the update may be included.
    pub valid_until_height: u64,
    /// Exactly the quorum of the committee in force at the inclusion height, ascending index.
    pub approvals: Vec<CommitteeApproval>,
    /// BIP-340 consent of the current vault's `internal_key` (`Normal` with a vault in force).
    pub current_vault_sig: Option<Vec<u8>>,
    /// BIP-340 possession proof of `new_vault.internal_key`.
    pub new_internal_pop: Vec<u8>,
    /// BIP-340 possession proof of `new_vault.recovery_key`.
    pub new_recovery_pop: Vec<u8>,
}

impl VaultUpdate {
    /// What every signature of the update covers: the network, the path, the new vault, the
    /// expiry and the vault state it replaces (`vault_state_hash`), so it cannot be replayed
    /// after another replacement.
    pub fn body_hash(&self, chain_id: u32, vault_state_hash: &Hash256) -> Hash256 {
        let mut buf = Vec::with_capacity(4 + 1 + 66 + 8 + 32);
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.push(self.kind.tag());
        buf.extend_from_slice(&self.new_vault.encode());
        buf.extend_from_slice(&self.valid_until_height.to_le_bytes());
        buf.extend_from_slice(vault_state_hash);
        hash::vault_update_body(&buf)
    }

    /// Signed by each approving committee member (ML-DSA, consensus key).
    pub fn approval_digest(
        &self,
        chain_id: u32,
        committee_hash: &Hash256,
        vault_state_hash: &Hash256,
    ) -> Hash256 {
        let mut buf = [0u8; 4 + 32 + 32];
        buf[0..4].copy_from_slice(&chain_id.to_le_bytes());
        buf[4..36].copy_from_slice(committee_hash);
        buf[36..68].copy_from_slice(&self.body_hash(chain_id, vault_state_hash));
        hash::vault_approval(&buf)
    }

    /// Signed by the current vault's `internal_key` (BIP-340) on the normal path.
    pub fn consent_digest(
        &self,
        chain_id: u32,
        current: &VaultDescriptor,
        vault_state_hash: &Hash256,
    ) -> Hash256 {
        let mut buf = [0u8; 4 + 32 + 32];
        buf[0..4].copy_from_slice(&chain_id.to_le_bytes());
        buf[4..36].copy_from_slice(&current.id(chain_id));
        buf[36..68].copy_from_slice(&self.body_hash(chain_id, vault_state_hash));
        hash::vault_consent(&buf)
    }

    /// Signed by each new key (BIP-340): proves the key is controlled, for its role.
    pub fn possession_digest(
        chain_id: u32,
        new_vault: &VaultDescriptor,
        role: VaultKeyRole,
    ) -> Hash256 {
        let mut buf = [0u8; 4 + 32 + 1];
        buf[0..4].copy_from_slice(&chain_id.to_le_bytes());
        buf[4..36].copy_from_slice(&new_vault.id(chain_id));
        buf[36] = role.tag();
        hash::vault_possession(&buf)
    }

    /// Commitment carried by `BlockHeader::vault_update_hash`.
    pub fn hash(&self) -> Result<Hash256, DomainError> {
        let bytes = postcard::to_allocvec(self)
            .map_err(|e| DomainError::SerializationError(e.to_string()))?;
        Ok(hash::vault_update(&bytes))
    }

    /// Signs and records this committee member's approval (kept in ascending index order).
    pub fn approve(
        &mut self,
        chain_id: u32,
        committee: &CommitteeConfig,
        vault_state_hash: &Hash256,
        seed: &crate::domain::crypto::MlDsaSecretSeed,
    ) -> Result<u16, DomainError> {
        let idx = committee.epoch().index_of(&seed.public_key()).ok_or(
            DomainError::InvalidVaultUpdate("approver is not a member of the committee in force"),
        )?;
        let digest = self.approval_digest(chain_id, &committee.committee_hash, vault_state_hash);
        self.approvals.retain(|a| a.validator_index != idx);
        self.approvals.push(CommitteeApproval {
            validator_index: idx,
            signature: seed.sign(&digest),
        });
        self.approvals.sort_by_key(|a| a.validator_index);
        Ok(idx)
    }
}

/// BIP-340 signature of `digest` by secret key `secret` (x-only public key implied).
pub fn sign_bip340(secret: &[u8; 32], digest: &Hash256) -> Result<Vec<u8>, DomainError> {
    let secp = Secp256k1::signing_only();
    let sk = SecretKey::from_slice(secret)
        .map_err(|_| DomainError::InvalidVaultDescriptor("invalid secp256k1 secret key"))?;
    let keypair = Keypair::from_secret_key(&secp, &sk);
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &keypair);
    Ok(sig.as_ref().to_vec())
}

/// x-only public key of a secp256k1 secret key.
pub fn x_only_public_key(secret: &[u8; 32]) -> Result<[u8; 32], DomainError> {
    let secp = Secp256k1::signing_only();
    let sk = SecretKey::from_slice(secret)
        .map_err(|_| DomainError::InvalidVaultDescriptor("invalid secp256k1 secret key"))?;
    Ok(Keypair::from_secret_key(&secp, &sk)
        .x_only_public_key()
        .0
        .serialize())
}

/// Verifies a BIP-340 signature by x-only key `key` over `digest`.
pub fn verify_bip340(key: &[u8; 32], digest: &Hash256, signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        XOnlyPublicKey::from_slice(key),
        schnorr::Signature::from_slice(signature),
    ) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(*digest), &pk)
        .is_ok()
}

/// One vault of the chain's history and the L1 heights at which it took over.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultEpoch {
    /// Position in the history (0 = first vault).
    pub seq: u32,
    pub descriptor: VaultDescriptor,
    /// L2 height of the block that included the update (0 for a genesis vault).
    pub inclusion_height: u64,
    /// First L1 height whose deposits to this vault are accepted.
    pub start_l1: u64,
    /// Deposits to the previous vault are accepted below this L1 height (equal to `start_l1`
    /// when there is no previous vault).
    pub predecessor_close_l1: u64,
}

/// The chain's Peg-In vaults over time (ascending `seq`). Empty: the network has no vault and
/// mints no Peg-Ins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultSchedule {
    epochs: Vec<VaultEpoch>,
    /// `script_pubkey` of each epoch, index-aligned (derived once).
    scripts: Vec<Vec<u8>>,
}

/// Accepting window of one vault, in L1 heights: `[start_l1, end_l1)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultWindow {
    pub epoch: VaultEpoch,
    pub script_pubkey: Vec<u8>,
    /// `None` while no successor closes it.
    pub end_l1: Option<u64>,
}

impl VaultSchedule {
    /// Schedule with the genesis vault (if any), accepting deposits from L1 height 0.
    pub fn from_genesis(vault: Option<VaultDescriptor>) -> Result<Self, DomainError> {
        let mut s = Self::default();
        if let Some(descriptor) = vault {
            s.push(VaultEpoch {
                seq: 0,
                descriptor,
                inclusion_height: 0,
                start_l1: 0,
                predecessor_close_l1: 0,
            })?;
        }
        Ok(s)
    }

    /// Rebuilds a schedule from persisted epochs (any order).
    pub fn from_epochs(mut epochs: Vec<VaultEpoch>) -> Result<Self, DomainError> {
        epochs.sort_by_key(|e| e.seq);
        let mut s = Self::default();
        for e in epochs {
            s.push(e)?;
        }
        Ok(s)
    }

    pub fn epochs(&self) -> &[VaultEpoch] {
        &self.epochs
    }

    pub fn latest(&self) -> Option<&VaultEpoch> {
        self.epochs.last()
    }

    /// Appends an epoch produced by [`validate_included_vault_update`] (or loaded from disk).
    pub fn push(&mut self, next: VaultEpoch) -> Result<(), DomainError> {
        let expected_seq = self.epochs.len() as u32;
        if next.seq != expected_seq
            || self
                .latest()
                .is_some_and(|l| next.inclusion_height <= l.inclusion_height && next.seq > 0)
        {
            return Err(DomainError::InvalidVaultUpdate(
                "vault epoch does not extend the schedule",
            ));
        }
        self.scripts.push(next.descriptor.script_pubkey()?);
        self.epochs.push(next);
        Ok(())
    }

    /// Drops the epoch included at L2 height `height` (rollback of that block).
    pub fn rollback_inclusion(&mut self, height: u64) -> bool {
        if self
            .latest()
            .is_some_and(|l| l.seq > 0 && l.inclusion_height == height)
        {
            self.epochs.pop();
            self.scripts.pop();
            return true;
        }
        false
    }

    /// Every vault with its accepting window, oldest first.
    pub fn windows(&self) -> Vec<VaultWindow> {
        self.epochs
            .iter()
            .enumerate()
            .map(|(i, e)| VaultWindow {
                epoch: *e,
                script_pubkey: self.scripts[i].clone(),
                end_l1: self.epochs.get(i + 1).map(|n| n.predecessor_close_l1),
            })
            .collect()
    }

    /// Whether a deposit paying `script_pubkey`, confirmed at L1 height `l1_height`, is a
    /// valid Peg-In.
    pub fn accepts(&self, script_pubkey: &[u8], l1_height: u64) -> bool {
        self.epochs.iter().enumerate().any(|(i, e)| {
            let end = self
                .epochs
                .get(i + 1)
                .map_or(u64::MAX, |n| n.predecessor_close_l1);
            self.scripts[i] == script_pubkey && e.start_l1 <= l1_height && l1_height < end
        })
    }

    /// Vault a depositor should pay at L1 height `l1_height`: the newest one accepting then.
    pub fn deposit_vault_at(&self, l1_height: u64) -> Option<VaultWindow> {
        self.windows()
            .into_iter()
            .rev()
            .find(|w| w.epoch.start_l1 <= l1_height && w.end_l1.is_none_or(|end| l1_height < end))
    }

    /// Scripts whose deposits can still be minted at or after L1 height `from_l1` (deposits
    /// confirmed before a vault closed keep maturing after it), plus pending vaults.
    pub fn watched_scripts(&self, from_l1: u64) -> Vec<Vec<u8>> {
        self.windows()
            .into_iter()
            .filter(|w| {
                w.end_l1.is_none_or(|end| {
                    end.saturating_add(crate::domain::model::MIN_L1_CONFIRMATIONS) > from_l1
                })
            })
            .map(|w| w.script_pubkey)
            .collect()
    }

    /// Whether a replacement is still pending (new vault not started) or draining (previous
    /// vault still open) at L1 height `l1_height`.
    pub fn is_busy(&self, l1_height: u64) -> bool {
        self.latest()
            .is_some_and(|l| l.start_l1.max(l.predecessor_close_l1) > l1_height)
    }

    /// State a vault update builds on (`vault_state_hash`): the latest epoch, or "no vault".
    pub fn state_hash(&self, chain_id: u32) -> Hash256 {
        let mut buf = Vec::with_capacity(4 + 1 + 4 + 66);
        buf.extend_from_slice(&chain_id.to_le_bytes());
        match self.latest() {
            None => buf.push(0),
            Some(l) => {
                buf.push(1);
                buf.extend_from_slice(&l.seq.to_le_bytes());
                buf.extend_from_slice(&l.descriptor.encode());
            }
        }
        hash::vault_state(&buf)
    }
}

/// Height-independent checks of an update against the current vault state and the approving
/// committee (also run when an update is submitted to the pool): descriptor, path rules,
/// consent of the current vault, possession proofs of the new keys and the committee quorum.
pub fn verify_vault_update_authorization(
    update: &VaultUpdate,
    vaults: &VaultSchedule,
    committee: &CommitteeConfig,
    chain_id: u32,
) -> Result<(), DomainError> {
    update.new_vault.validate()?;
    if vaults
        .epochs()
        .iter()
        .any(|e| e.descriptor.id(chain_id) == update.new_vault.id(chain_id))
    {
        return Err(DomainError::InvalidVaultUpdate(
            "the new vault was already used by this network",
        ));
    }
    let state = vaults.state_hash(chain_id);
    match (update.kind, vaults.latest()) {
        (VaultUpdateKind::Normal, Some(current)) => {
            let sig =
                update
                    .current_vault_sig
                    .as_deref()
                    .ok_or(DomainError::InvalidVaultUpdate(
                        "the normal path needs the consent of the current vault key",
                    ))?;
            let digest = update.consent_digest(chain_id, &current.descriptor, &state);
            if !verify_bip340(&current.descriptor.internal_key, &digest, sig) {
                return Err(DomainError::InvalidVaultUpdate(
                    "invalid consent signature of the current vault key",
                ));
            }
        }
        (VaultUpdateKind::Normal, None) => {
            if update.current_vault_sig.is_some() {
                return Err(DomainError::InvalidVaultUpdate(
                    "the first vault has no current vault to consent",
                ));
            }
        }
        (VaultUpdateKind::Emergency, Some(_)) => {
            if update.current_vault_sig.is_some() {
                return Err(DomainError::InvalidVaultUpdate(
                    "the emergency path carries no current vault signature",
                ));
            }
        }
        (VaultUpdateKind::Emergency, None) => {
            return Err(DomainError::InvalidVaultUpdate(
                "a network without a vault registers its first vault on the normal path",
            ));
        }
    }
    for (role, key, pop) in [
        (
            VaultKeyRole::Internal,
            &update.new_vault.internal_key,
            &update.new_internal_pop,
        ),
        (
            VaultKeyRole::Recovery,
            &update.new_vault.recovery_key,
            &update.new_recovery_pop,
        ),
    ] {
        let digest = VaultUpdate::possession_digest(chain_id, &update.new_vault, role);
        if !verify_bip340(key, &digest, pop) {
            return Err(DomainError::InvalidVaultUpdate(match role {
                VaultKeyRole::Internal => "invalid possession proof of the new internal key",
                VaultKeyRole::Recovery => "invalid possession proof of the new recovery key",
            }));
        }
    }

    if !committee.is_enforced() {
        return Err(DomainError::InvalidVaultUpdate(
            "vaults change only under a BFT committee",
        ));
    }
    if update.approvals.len() != committee.quorum_threshold {
        return Err(DomainError::InsufficientQuorum {
            actual: update.approvals.len(),
            required: committee.quorum_threshold,
        });
    }
    let digest = update.approval_digest(chain_id, &committee.committee_hash, &state);
    let mut prev: Option<u16> = None;
    for a in &update.approvals {
        if prev.is_some_and(|p| a.validator_index <= p) {
            return Err(DomainError::InvalidVaultUpdate(
                "approvals must be distinct and in ascending validator order",
            ));
        }
        prev = Some(a.validator_index);
        let pk = committee.members.get(a.validator_index as usize).ok_or(
            DomainError::InvalidValidatorIndex {
                index: a.validator_index,
                committee_size: committee.members.len(),
            },
        )?;
        pk.verify(&digest, &a.signature)
            .map_err(|_| DomainError::InvalidValidatorSignature(a.validator_index))?;
    }
    Ok(())
}

/// Full check of an update included in the block at L2 `block_height` whose header anchors
/// L1 height `l1_anchor_height`; returns the vault epoch it creates. `committee` is the
/// committee in force at `block_height` (it also finalizes the block).
pub fn validate_included_vault_update(
    update: &VaultUpdate,
    vaults: &VaultSchedule,
    committee: &CommitteeConfig,
    params: &VaultRotationParams,
    chain_id: u32,
    block_height: u64,
    l1_anchor_height: u64,
) -> Result<VaultEpoch, DomainError> {
    if block_height > update.valid_until_height {
        return Err(DomainError::InvalidVaultUpdate("vault update expired"));
    }
    if vaults.is_busy(l1_anchor_height) {
        return Err(DomainError::InvalidVaultUpdate(
            "another vault change is still pending or draining",
        ));
    }
    verify_vault_update_authorization(update, vaults, committee, chain_id)?;
    let first_new = l1_anchor_height
        .checked_add(1)
        .ok_or(DomainError::ArithmeticOverflow)?;
    let close_previous = first_new
        .checked_add(params.grace_l1_blocks)
        .ok_or(DomainError::ArithmeticOverflow)?;
    let start_l1 = match update.kind {
        VaultUpdateKind::Normal => first_new,
        VaultUpdateKind::Emergency => first_new
            .checked_add(params.emergency_delay_l1_blocks)
            .ok_or(DomainError::ArithmeticOverflow)?,
    };
    let predecessor_close_l1 = if vaults.latest().is_some() {
        close_previous
    } else {
        start_l1
    };
    Ok(VaultEpoch {
        seq: vaults.epochs().len() as u32,
        descriptor: update.new_vault,
        inclusion_height: block_height,
        start_l1,
        predecessor_close_l1,
    })
}
