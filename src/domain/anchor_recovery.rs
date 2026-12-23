//! R7: anchor key rotation and recovery through Bitcoin (PROTOCOL.md §6).
//!
//! The anchor keys of the genesis are replaced by a **recovery transaction** on Bitcoin, signed
//! by an m-of-n quorum of cold recovery keys. It needs no L2 block, so it works while a leaked
//! anchor key has halted the chain, and the committee has no say over anchors. Every node and
//! verifier derives the same [`KeyEpochs`] from the genesis plus the recovery transactions it
//! reads on Bitcoin.
//!
//! Recovery transaction:
//!
//! ```text
//! vin:        spends an output of the recovery script in force
//! out 0..n-1: P2TR of each new anchor signer policy (1 <= n <= 3, distinct)
//! out n:      P2TR of the next recovery script (the same one, or a new one)
//! out k:      OP_RETURN "QRK1" || chain_id (BE) || version || n || revoke_from_l1 (BE u32)
//! ```
//!
//! R8 (PROTOCOL.md §5): anchor keys are m-of-n [`SignerPolicy`] scripts, the same `multi_a` leaf under the
//! NUMS internal key as the recovery quorum. A single leaked signer key cannot anchor.

use crate::domain::crypto::Hash256;
use crate::domain::error::DomainError;
use bitcoin::ScriptBuf;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL, OP_RETURN};
use bitcoin::script::{Instruction, Script};
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{TaprootBuilder, TaprootSpendInfo};
use serde::{Deserialize, Serialize};

/// Magic of a recovery `OP_RETURN`.
pub const RECOVERY_MAGIC: [u8; 4] = *b"QRK1";
/// Recovery payload version understood by this node.
pub const RECOVERY_VERSION: u8 = 1;
/// `MAGIC(4) || chain_id(4) || version(1) || n(1) || revoke_from_l1(4)`.
pub const RECOVERY_OP_RETURN_LEN: usize = 14;
/// An m-of-n quorum (anchor signers or recovery custodians) has at most this many keys.
pub const MAX_QUORUM_KEYS: usize = 5;
/// A recovery or an amendment installs at most this many anchor signer policies.
pub const MAX_ANCHOR_POLICIES: usize = 3;
/// Default `recovery.max_revoke_l1_blocks` (~4 weeks of Bitcoin blocks).
pub const DEFAULT_MAX_REVOKE_L1_BLOCKS: u64 = 4_032;
pub const MIN_MAX_REVOKE_L1_BLOCKS: u64 = 144;
pub const MAX_MAX_REVOKE_L1_BLOCKS: u64 = 52_560;
/// BIP-341 "nothing up my sleeve" point: an internal key nobody can spend with, so the
/// recovery output has no key path.
pub const NUMS_INTERNAL_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// The 32-byte witness program of a P2TR output (the tweaked output key). Authorized anchor
/// signers and recovery scripts are identified by it.
pub type OutputKey = [u8; 32];

/// The output key of a P2TR `script_pubkey` (`OP_1 <32 bytes>`), if it is one.
pub fn p2tr_output_key(script_pubkey: &[u8]) -> Option<OutputKey> {
    match script_pubkey {
        [0x51, 0x20, rest @ ..] if rest.len() == 32 => rest.try_into().ok(),
        _ => None,
    }
}

/// The P2TR `script_pubkey` of an output key.
pub fn p2tr_script(output_key: &OutputKey) -> ScriptBuf {
    let mut bytes = Vec::with_capacity(34);
    bytes.extend_from_slice(&[0x51, 0x20]);
    bytes.extend_from_slice(output_key);
    ScriptBuf::from_bytes(bytes)
}

/// Why a set of keys and a threshold do not form a valid m-of-n quorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumFault {
    KeyCount,
    InvalidKey,
    DuplicateKey,
    Threshold,
}

impl QuorumFault {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyCount => "must hold 1..=5 keys",
            Self::InvalidKey => "holds an invalid x-only key",
            Self::DuplicateKey => "holds a duplicate key",
            Self::Threshold => "threshold must be within 1..=keys",
        }
    }
}

fn quorum_fault(keys: &[[u8; 32]], threshold: u8) -> Option<QuorumFault> {
    if keys.is_empty() || keys.len() > MAX_QUORUM_KEYS {
        return Some(QuorumFault::KeyCount);
    }
    for (i, key) in keys.iter().enumerate() {
        if XOnlyPublicKey::from_slice(key).is_err() {
            return Some(QuorumFault::InvalidKey);
        }
        if keys[..i].contains(key) {
            return Some(QuorumFault::DuplicateKey);
        }
    }
    if threshold == 0 || usize::from(threshold) > keys.len() {
        return Some(QuorumFault::Threshold);
    }
    None
}

/// m-of-n anchor signers (R8, PROTOCOL.md §5.1): one `multi_a` leaf under the NUMS internal key, spent
/// through the script path. An anchor needs `threshold` of the `keys`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct SignerPolicy {
    /// x-only secp256k1 keys, in script order (1..=5, distinct).
    pub keys: Vec<[u8; 32]>,
    /// Signatures needed (1..=keys.len()).
    pub threshold: u8,
}

impl SignerPolicy {
    pub fn new(keys: Vec<[u8; 32]>, threshold: u8) -> Self {
        Self { keys, threshold }
    }

    /// `None` when valid, else what is wrong (without a field prefix).
    pub fn fault(&self) -> Option<QuorumFault> {
        quorum_fault(&self.keys, self.threshold)
    }

    /// The single tapscript leaf: `<k1> CHECKSIG <k2> CHECKSIGADD ... <m> NUMEQUAL`.
    pub fn leaf_script(&self) -> Result<ScriptBuf, DomainError> {
        multi_a_leaf_script(&self.keys, self.threshold)
    }

    /// BIP-341 spend info (NUMS internal key, one leaf).
    pub fn spend_info(&self) -> Result<TaprootSpendInfo, DomainError> {
        multi_a_spend_info(&self.keys, self.threshold)
    }

    /// Output key of the policy's P2TR script (what the anchor index authorizes).
    pub fn output_key(&self) -> Result<OutputKey, DomainError> {
        Ok(self
            .spend_info()?
            .output_key()
            .to_x_only_public_key()
            .serialize())
    }

    /// The P2TR `script_pubkey` an anchor spends and its change returns to.
    pub fn script_pubkey(&self) -> Result<ScriptBuf, DomainError> {
        Ok(p2tr_script(&self.output_key()?))
    }

    /// Whether any key is shared with `other` (anchor signers and recovery custodians must be
    /// distinct people: one key in both roles joins the hot and the cold quorum).
    pub fn shares_a_key_with(&self, other: &[[u8; 32]]) -> bool {
        self.keys.iter().any(|k| other.contains(k))
    }
}

/// `<threshold>:<x-only hex>,<x-only hex>,...` (the CLI form).
impl std::fmt::Display for SignerPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:", self.threshold)?;
        for (i, k) in self.keys.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            f.write_str(&hex::encode(k))?;
        }
        Ok(())
    }
}

impl std::str::FromStr for SignerPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (m, keys) = s
            .split_once(':')
            .ok_or_else(|| format!("signer policy '{s}' must be <threshold>:<key>,<key>,..."))?;
        let threshold: u8 = m
            .trim()
            .parse()
            .map_err(|e| format!("signer policy '{s}': threshold: {e}"))?;
        let keys = keys
            .split(',')
            .map(|k| {
                hex::decode(k.trim())
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| format!("signer policy '{s}': '{k}' is not a 32-byte hex key"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let policy = Self { keys, threshold };
        match policy.fault() {
            Some(why) => Err(format!("signer policy '{s}' {}", why.as_str())),
            None => Ok(policy),
        }
    }
}

/// Cold m-of-n quorum that may replace the anchor keys (genesis `anchoring.recovery`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryParams {
    /// x-only secp256k1 keys of the recovery custodians (1..=5, distinct).
    pub keys: Vec<[u8; 32]>,
    /// Signatures needed (1..=keys.len()).
    pub threshold: u8,
    /// How far back (in Bitcoin blocks) a recovery may revoke anchors of the set it replaces.
    pub max_revoke_l1_blocks: u64,
}

impl RecoveryParams {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(why) = quorum_fault(&self.keys, self.threshold) {
            return Err(DomainError::InvalidGenesis(match why {
                QuorumFault::KeyCount => "anchoring.recovery.keys must hold 1..=5 keys",
                QuorumFault::InvalidKey => "anchoring.recovery.keys holds an invalid x-only key",
                QuorumFault::DuplicateKey => "anchoring.recovery.keys holds a duplicate key",
                QuorumFault::Threshold => "anchoring.recovery.threshold must be within 1..=keys",
            }));
        }
        if !(MIN_MAX_REVOKE_L1_BLOCKS..=MAX_MAX_REVOKE_L1_BLOCKS)
            .contains(&self.max_revoke_l1_blocks)
        {
            return Err(DomainError::InvalidGenesis(
                "anchoring.recovery.max_revoke_l1_blocks must be within 144..=52560",
            ));
        }
        Ok(())
    }

    /// The quorum as a policy (same script shape as the anchor signers).
    pub fn policy(&self) -> SignerPolicy {
        SignerPolicy::new(self.keys.clone(), self.threshold)
    }

    /// The single tapscript leaf: `<k1> CHECKSIG <k2> CHECKSIGADD ... <m> NUMEQUAL`.
    pub fn leaf_script(&self) -> Result<ScriptBuf, DomainError> {
        multi_a_leaf_script(&self.keys, self.threshold)
    }

    /// BIP-341 spend info (NUMS internal key, one leaf).
    pub fn spend_info(&self) -> Result<TaprootSpendInfo, DomainError> {
        multi_a_spend_info(&self.keys, self.threshold)
    }

    /// Output key of the recovery script.
    pub fn output_key(&self) -> Result<OutputKey, DomainError> {
        self.policy().output_key()
    }
}

/// `multi_a` leaf of an m-of-n quorum: anchor signers and recovery custodians alike.
pub fn multi_a_leaf_script(keys: &[[u8; 32]], threshold: u8) -> Result<ScriptBuf, DomainError> {
    if keys.is_empty() || threshold == 0 || usize::from(threshold) > keys.len() {
        return Err(DomainError::InvalidGenesis(
            "an m-of-n quorum needs 1 <= threshold <= keys",
        ));
    }
    let mut builder = bitcoin::blockdata::script::Builder::new();
    for (i, key) in keys.iter().enumerate() {
        let xonly = XOnlyPublicKey::from_slice(key)
            .map_err(|_| DomainError::InvalidGenesis("quorum key is not a valid x-only key"))?;
        builder = builder.push_x_only_key(&xonly).push_opcode(if i == 0 {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGADD
        });
    }
    Ok(builder
        .push_int(i64::from(threshold))
        .push_opcode(OP_NUMEQUAL)
        .into_script())
}

/// Spend info of an m-of-n quorum: NUMS internal key (no key path), one `multi_a` leaf.
pub fn multi_a_spend_info(
    keys: &[[u8; 32]],
    threshold: u8,
) -> Result<TaprootSpendInfo, DomainError> {
    let nums = XOnlyPublicKey::from_slice(&NUMS_INTERNAL_KEY)
        .map_err(|_| DomainError::InvalidGenesis("invalid NUMS point"))?;
    TaprootBuilder::new()
        .add_leaf(0, multi_a_leaf_script(keys, threshold)?)
        .map_err(|_| DomainError::InvalidGenesis("cannot build the quorum leaf"))?
        .finalize(&Secp256k1::verification_only(), nums)
        .map_err(|_| DomainError::InvalidGenesis("incomplete quorum taproot tree"))
}

/// A recovery transaction read from Bitcoin (structurally valid; whether it applies depends on
/// the recovery script in force, see [`KeyEpochs`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryRecord {
    pub l1_height: u64,
    /// Bitcoin txid (internal byte order).
    pub l1_txid: Hash256,
    /// Output keys of the P2TR outputs it spends.
    pub spent_keys: Vec<OutputKey>,
    pub new_anchor_keys: Vec<OutputKey>,
    pub next_recovery_key: OutputKey,
    /// `0`: no revocation; else anchors of the replaced set at L1 height `>=` this are void.
    pub revoke_from_l1: u64,
}

impl RecoveryRecord {
    fn order(&self) -> (u64, Hash256) {
        (self.l1_height, self.l1_txid)
    }
}

/// Recovery `OP_RETURN` payload.
pub fn encode_recovery_payload(
    chain_id: u32,
    new_keys: u8,
    revoke_from_l1: u32,
) -> [u8; RECOVERY_OP_RETURN_LEN] {
    let mut out = [0u8; RECOVERY_OP_RETURN_LEN];
    out[0..4].copy_from_slice(&RECOVERY_MAGIC);
    out[4..8].copy_from_slice(&chain_id.to_be_bytes());
    out[8] = RECOVERY_VERSION;
    out[9] = new_keys;
    out[10..14].copy_from_slice(&revoke_from_l1.to_be_bytes());
    out
}

/// The single push of an `OP_RETURN <data>` script.
fn op_return_data(script_pubkey: &[u8]) -> Option<&[u8]> {
    let script = Script::from_bytes(script_pubkey);
    let mut ins = script.instructions();
    match ins.next()? {
        Ok(Instruction::Op(op)) if op == OP_RETURN => {}
        _ => return None,
    }
    let data = match ins.next()? {
        Ok(Instruction::PushBytes(pb)) => pb.as_bytes(),
        _ => return None,
    };
    ins.next().is_none().then_some(data)
}

/// Parses a recovery transaction of network `chain_id` from its prevout and output scripts.
/// `None` when it is not one (no `QRK1` payload of this chain, unknown version, malformed
/// outputs, or more than one recovery payload).
pub fn parse_recovery_tx(
    prevout_scripts: &[&[u8]],
    output_scripts: &[&[u8]],
    chain_id: u32,
    l1_height: u64,
    l1_txid: Hash256,
) -> Option<RecoveryRecord> {
    let mut payloads = output_scripts
        .iter()
        .filter_map(|s| op_return_data(s))
        .filter(|d| d.len() >= 4 && d[0..4] == RECOVERY_MAGIC);
    let data = payloads.next()?;
    if payloads.next().is_some()
        || data.len() != RECOVERY_OP_RETURN_LEN
        || u32::from_be_bytes(data[4..8].try_into().ok()?) != chain_id
        || data[8] != RECOVERY_VERSION
    {
        return None;
    }
    let n = usize::from(data[9]);
    let revoke_from_l1 = u64::from(u32::from_be_bytes(data[10..14].try_into().ok()?));
    if n == 0 || n > MAX_ANCHOR_POLICIES || output_scripts.len() <= n {
        return None;
    }
    let mut new_anchor_keys = Vec::with_capacity(n);
    for script in &output_scripts[..n] {
        let key = p2tr_output_key(script)?;
        if new_anchor_keys.contains(&key) {
            return None;
        }
        new_anchor_keys.push(key);
    }
    let next_recovery_key = p2tr_output_key(output_scripts[n])?;
    Some(RecoveryRecord {
        l1_height,
        l1_txid,
        spent_keys: prevout_scripts
            .iter()
            .filter_map(|s| p2tr_output_key(s))
            .collect(),
        new_anchor_keys,
        next_recovery_key,
        revoke_from_l1,
    })
}

/// Release amendment of the anchoring rules (R7b, D27): the last resort when the recovery
/// quorum itself is lost or compromised. Distributed in `checkpoints.json`, it acts as a
/// synthetic recovery at Bitcoin height `from_l1_height` (Y) revoking from `revoke_from_l1`
/// (X), with no bound on how far back:
///
/// - recovery transactions mined in `[X, Y]` are void (a stolen quorum may have installed the
///   attacker's keys there);
/// - every anchor key set stops authorizing at X, and nothing counts in `[X, Y]`;
/// - the `signers` policies authorize from `Y + 1`;
/// - `recovery` becomes the recovery script in force: later recoveries must spend it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchoringAmendment {
    pub from_l1_height: u64,
    pub revoke_from_l1: u64,
    /// Anchor signer policies installed (1..=3, distinct scripts).
    pub signers: Vec<SignerPolicy>,
    pub recovery: RecoveryParams,
    /// Informational; not part of [`AnchoringAmendment::hash`].
    #[serde(default)]
    pub reason: String,
}

impl AnchoringAmendment {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.signers.is_empty() || self.signers.len() > MAX_ANCHOR_POLICIES {
            return Err(DomainError::InvalidAnchoringAmendment(
                "signers must hold 1..=3 anchor signer policies",
            ));
        }
        for (i, policy) in self.signers.iter().enumerate() {
            if let Some(why) = policy.fault() {
                return Err(DomainError::InvalidAnchoringAmendment(match why {
                    QuorumFault::KeyCount => "a signer policy must hold 1..=5 keys",
                    QuorumFault::InvalidKey => "a signer policy holds an invalid x-only key",
                    QuorumFault::DuplicateKey => "a signer policy holds a duplicate key",
                    QuorumFault::Threshold => "a signer policy threshold must be within 1..=keys",
                }));
            }
            if self.signers[..i].contains(policy) {
                return Err(DomainError::InvalidAnchoringAmendment(
                    "signers holds a duplicate policy",
                ));
            }
            if policy.shares_a_key_with(&self.recovery.keys) {
                return Err(DomainError::InvalidAnchoringAmendment(
                    "a key cannot be both an anchor signer and a recovery key",
                ));
            }
        }
        self.recovery.validate()?;
        if self.revoke_from_l1 > self.from_l1_height {
            return Err(DomainError::InvalidAnchoringAmendment(
                "revoke_from_l1 must not exceed from_l1_height",
            ));
        }
        if self.from_l1_height > u64::from(u32::MAX) {
            return Err(DomainError::InvalidAnchoringAmendment(
                "from_l1_height is not a Bitcoin height",
            ));
        }
        Ok(())
    }

    /// Identity of the amendment (everything but `reason`): operators compare it to check they
    /// run the same release.
    pub fn hash(&self) -> Hash256 {
        let signer_keys: usize = self.signers.iter().map(|p| p.keys.len()).sum();
        let mut m = Vec::with_capacity(32 + 33 * (signer_keys + self.recovery.keys.len()));
        m.extend_from_slice(&self.from_l1_height.to_be_bytes());
        m.extend_from_slice(&self.revoke_from_l1.to_be_bytes());
        m.push(self.signers.len() as u8);
        for p in &self.signers {
            m.push(p.keys.len() as u8);
            for k in &p.keys {
                m.extend_from_slice(k);
            }
            m.push(p.threshold);
        }
        m.push(self.recovery.keys.len() as u8);
        for k in &self.recovery.keys {
            m.extend_from_slice(k);
        }
        m.push(self.recovery.threshold);
        m.extend_from_slice(&self.recovery.max_revoke_l1_blocks.to_be_bytes());
        crate::domain::crypto::hash::anchoring_amendment(&m)
    }
}

/// Checks every amendment and their order (strictly increasing `from_l1_height`).
pub fn validate_amendments(amendments: &[AnchoringAmendment]) -> Result<(), DomainError> {
    for (i, a) in amendments.iter().enumerate() {
        a.validate()?;
        if i > 0 && a.from_l1_height <= amendments[i - 1].from_l1_height {
            return Err(DomainError::InvalidAnchoringAmendment(
                "amendments must come in strictly increasing from_l1_height",
            ));
        }
    }
    Ok(())
}

/// An amendment resolved to output keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedAmendment {
    pub from_l1_height: u64,
    pub revoke_from_l1: u64,
    pub keys: Vec<OutputKey>,
    pub recovery_key: OutputKey,
    pub max_revoke_l1_blocks: u64,
    pub hash: Hash256,
    pub reason: String,
}

impl AppliedAmendment {
    fn resolve(a: &AnchoringAmendment) -> Result<Self, DomainError> {
        Ok(Self {
            from_l1_height: a.from_l1_height,
            revoke_from_l1: a.revoke_from_l1,
            keys: a
                .signers
                .iter()
                .map(SignerPolicy::output_key)
                .collect::<Result<_, _>>()?,
            recovery_key: a.recovery.output_key()?,
            max_revoke_l1_blocks: a.recovery.max_revoke_l1_blocks,
            hash: a.hash(),
            reason: a.reason.clone(),
        })
    }

    fn voids(&self, l1_height: u64) -> bool {
        (self.revoke_from_l1..=self.from_l1_height).contains(&l1_height)
    }
}

/// Anchor keys valid over a range of Bitcoin heights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEpoch {
    pub keys: Vec<OutputKey>,
    /// First L1 height whose anchors this set authorizes.
    pub from_l1: u64,
    /// First L1 height it no longer authorizes (`None`: still in force). An epoch revoked
    /// before it began (`until_l1 <= from_l1`) authorizes nothing.
    pub until_l1: Option<u64>,
}

impl KeyEpoch {
    fn covers(&self, l1_height: u64) -> bool {
        l1_height >= self.from_l1 && self.until_l1.is_none_or(|u| l1_height < u)
    }
}

/// What the epochs are derived from (genesis plus release amendments).
#[derive(Clone, Debug, PartialEq, Eq)]
struct EpochRules {
    genesis_keys: Vec<OutputKey>,
    genesis_recovery_key: OutputKey,
    genesis_max_revoke: u64,
    amendments: Vec<AppliedAmendment>,
}

/// Which keys authorize an anchor at which Bitcoin height: the genesis set, then one epoch per
/// applied recovery or release amendment, in Bitcoin-height order (PROTOCOL.md §6.3, §6.6).
/// Deterministic in the genesis, the amendments and the set of recovery records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEpochs {
    epochs: Vec<KeyEpoch>,
    /// Recovery output keys in force over time (the last one is current).
    recovery_keys: Vec<OutputKey>,
    applied: Vec<RecoveryRecord>,
    max_revoke_l1_blocks: u64,
    /// `None`: every signer counts (networks without `anchoring.signers`, pre-filtered sources).
    rules: Option<EpochRules>,
}

impl Default for KeyEpochs {
    fn default() -> Self {
        Self::unrestricted()
    }
}

impl KeyEpochs {
    /// Any signer authorizes (anchors are not enforced).
    pub fn unrestricted() -> Self {
        Self {
            epochs: Vec::new(),
            recovery_keys: Vec::new(),
            applied: Vec::new(),
            max_revoke_l1_blocks: 0,
            rules: None,
        }
    }

    /// The genesis epoch alone: the genesis anchor keys from L1 height 0.
    pub fn from_genesis(
        params: &crate::domain::anchor::AnchoringParams,
    ) -> Result<Self, DomainError> {
        Self::from_rules(params, &[])
    }

    /// The genesis epoch plus the release amendments (no recovery applied yet).
    pub fn from_rules(
        params: &crate::domain::anchor::AnchoringParams,
        amendments: &[AnchoringAmendment],
    ) -> Result<Self, DomainError> {
        let Some(signers) = &params.signers else {
            if !amendments.is_empty() {
                return Err(DomainError::InvalidAnchoringAmendment(
                    "a network without anchoring.signers takes no amendment",
                ));
            }
            return Ok(Self::unrestricted());
        };
        validate_amendments(amendments)?;
        let recovery = params.recovery.as_ref().ok_or(DomainError::InvalidGenesis(
            "anchoring.recovery is required with anchoring.signers",
        ))?;
        let rules = EpochRules {
            genesis_keys: vec![signers.output_key()?],
            genesis_recovery_key: recovery.output_key()?,
            genesis_max_revoke: recovery.max_revoke_l1_blocks,
            amendments: amendments
                .iter()
                .map(AppliedAmendment::resolve)
                .collect::<Result<_, _>>()?,
        };
        Ok(Self::build(rules, &[]))
    }

    /// The epochs of the rules given `records`: replaces any recovery applied before. Applies,
    /// in Bitcoin-height order interleaved with the amendments, every record not voided by an
    /// amendment that spends the recovery script in force at its position and whose
    /// revocation is within bounds; the others are ignored.
    pub fn with_recoveries(self, records: &[RecoveryRecord]) -> Self {
        match self.rules {
            None => self,
            Some(rules) => Self::build(rules, records),
        }
    }

    fn build(rules: EpochRules, records: &[RecoveryRecord]) -> Self {
        let mut sorted: Vec<&RecoveryRecord> = records
            .iter()
            .filter(|r| !rules.amendments.iter().any(|a| a.voids(r.l1_height)))
            .collect();
        sorted.sort_by_key(|r| r.order());
        sorted.dedup_by_key(|r| r.l1_txid);
        let mut out = Self {
            epochs: vec![KeyEpoch {
                keys: rules.genesis_keys.clone(),
                from_l1: 0,
                until_l1: None,
            }],
            recovery_keys: vec![rules.genesis_recovery_key],
            applied: Vec::new(),
            max_revoke_l1_blocks: rules.genesis_max_revoke,
            rules: None,
        };
        let mut amendments = rules.amendments.iter().peekable();
        for rec in sorted {
            while let Some(a) = amendments.next_if(|a| a.from_l1_height < rec.l1_height) {
                out.amend(a);
            }
            out.apply(rec);
        }
        for a in amendments {
            out.amend(a);
        }
        out.rules = Some(rules);
        out
    }

    fn amend(&mut self, a: &AppliedAmendment) {
        for e in &mut self.epochs {
            e.until_l1 = Some(
                e.until_l1
                    .map_or(a.revoke_from_l1, |u| u.min(a.revoke_from_l1)),
            );
        }
        self.epochs.push(KeyEpoch {
            keys: a.keys.clone(),
            from_l1: a.from_l1_height + 1,
            until_l1: None,
        });
        self.recovery_keys.push(a.recovery_key);
        self.max_revoke_l1_blocks = a.max_revoke_l1_blocks;
    }

    fn apply(&mut self, rec: &RecoveryRecord) -> bool {
        let Some(current) = self.recovery_keys.last() else {
            return false;
        };
        if !rec.spent_keys.contains(current) {
            return false;
        }
        let h = rec.l1_height;
        if rec.revoke_from_l1 != 0
            && (rec.revoke_from_l1 > h || h - rec.revoke_from_l1 > self.max_revoke_l1_blocks)
        {
            return false;
        }
        let until = if rec.revoke_from_l1 == 0 {
            h
        } else {
            rec.revoke_from_l1
        };
        if let Some(last) = self.epochs.last_mut() {
            last.until_l1 = Some(until);
        }
        self.epochs.push(KeyEpoch {
            keys: rec.new_anchor_keys.clone(),
            from_l1: h + 1,
            until_l1: None,
        });
        self.recovery_keys.push(rec.next_recovery_key);
        self.applied.push(rec.clone());
        true
    }

    /// Whether an anchor spending `signer` and confirmed at `l1_height` is authorized.
    pub fn authorizes(&self, signer: &OutputKey, l1_height: u64) -> bool {
        self.rules.is_none()
            || self
                .epochs
                .iter()
                .any(|e| e.covers(l1_height) && e.keys.contains(signer))
    }

    pub fn is_unrestricted(&self) -> bool {
        self.rules.is_none()
    }

    /// Anchor keys in force now (empty when unrestricted).
    pub fn current_keys(&self) -> &[OutputKey] {
        self.epochs.last().map_or(&[], |e| e.keys.as_slice())
    }

    /// Recovery output key in force now.
    pub fn current_recovery_key(&self) -> Option<OutputKey> {
        self.recovery_keys.last().copied()
    }

    /// `max_revoke_l1_blocks` of the recovery quorum in force (`None` when unrestricted).
    pub fn max_revoke_l1_blocks(&self) -> Option<u64> {
        self.rules.as_ref().map(|_| self.max_revoke_l1_blocks)
    }

    /// Every recovery output key that was ever in force (all must be scanned on Bitcoin).
    pub fn recovery_keys(&self) -> &[OutputKey] {
        &self.recovery_keys
    }

    /// Every anchor key that was ever authorized (all must be scanned on Bitcoin).
    pub fn all_anchor_keys(&self) -> Vec<OutputKey> {
        let mut keys: Vec<OutputKey> = Vec::new();
        for k in self.epochs.iter().flat_map(|e| e.keys.iter()) {
            if !keys.contains(k) {
                keys.push(*k);
            }
        }
        keys
    }

    pub fn epochs(&self) -> &[KeyEpoch] {
        &self.epochs
    }

    /// Recoveries that took effect, in order.
    pub fn applied(&self) -> &[RecoveryRecord] {
        &self.applied
    }

    /// Release amendments, in order (all of them always take effect).
    pub fn amendments(&self) -> &[AppliedAmendment] {
        self.rules.as_ref().map_or(&[], |r| r.amendments.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::anchor::AnchoringParams;

    fn xonly(seed: u8) -> [u8; 32] {
        crate::domain::vault::x_only_public_key(&[seed; 32]).unwrap()
    }

    /// Output key of the 1-of-1 signer policy of `seed`.
    fn signer(seed: u8) -> OutputKey {
        SignerPolicy::new(vec![xonly(seed)], 1)
            .output_key()
            .unwrap()
    }

    fn params() -> AnchoringParams {
        AnchoringParams {
            signers: Some(SignerPolicy::new(vec![xonly(1)], 1)),
            max_gap_blocks: 4096,
            recovery: Some(RecoveryParams {
                keys: vec![xonly(10), xonly(11), xonly(12)],
                threshold: 2,
                max_revoke_l1_blocks: 1000,
            }),
        }
    }

    fn rec(
        h: u64,
        txid: u8,
        spent: OutputKey,
        new: OutputKey,
        next: OutputKey,
        revoke: u64,
    ) -> RecoveryRecord {
        RecoveryRecord {
            l1_height: h,
            l1_txid: [txid; 32],
            spent_keys: vec![spent],
            new_anchor_keys: vec![new],
            next_recovery_key: next,
            revoke_from_l1: revoke,
        }
    }

    #[test]
    fn recovery_params_rules() {
        let p = params();
        assert!(p.validate().is_ok());
        let r = p.recovery.unwrap();
        let mut bad = r.clone();
        bad.threshold = 4;
        assert!(bad.validate().is_err());
        bad.threshold = 0;
        assert!(bad.validate().is_err());
        let mut bad = r.clone();
        bad.keys.push(bad.keys[0]);
        assert!(bad.validate().is_err(), "duplicate");
        let mut bad = r.clone();
        bad.keys = (20..26).map(xonly).collect();
        assert!(bad.validate().is_err(), "more than 5 keys");
        let mut bad = r.clone();
        bad.max_revoke_l1_blocks = 143;
        assert!(bad.validate().is_err());
        bad.max_revoke_l1_blocks = 52_561;
        assert!(bad.validate().is_err());
        // The leaf is `<k1> CHECKSIG <k2> CHECKSIGADD <k3> CHECKSIGADD 2 NUMEQUAL`.
        let leaf = r.leaf_script().unwrap();
        let b = leaf.as_bytes();
        assert_eq!(b.len(), 3 * 34 + 2);
        assert_eq!((b[33], b[67], b[101]), (0xac, 0xba, 0xba));
        assert_eq!(&b[102..], &[0x52, 0x9c]);
        assert_ne!(r.output_key().unwrap(), NUMS_INTERNAL_KEY);
    }

    #[test]
    fn parses_only_well_formed_recoveries_of_this_chain() {
        let k = signer;
        let p2tr = |s: u8| p2tr_script(&k(s)).into_bytes();
        let op = |payload: &[u8]| {
            let mut v = vec![0x6a, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        };
        let payload = encode_recovery_payload(7, 2, 500);
        let spent = p2tr(10);
        let outs = [p2tr(2), p2tr(3), p2tr(11), op(&payload)];
        let refs: Vec<&[u8]> = outs.iter().map(|v| v.as_slice()).collect();
        let r = parse_recovery_tx(&[&spent], &refs, 7, 900, [1; 32]).unwrap();
        assert_eq!(r.new_anchor_keys, vec![k(2), k(3)]);
        assert_eq!(r.next_recovery_key, k(11));
        assert_eq!(r.spent_keys, vec![k(10)]);
        assert_eq!(r.revoke_from_l1, 500);
        assert!(
            parse_recovery_tx(&[&spent], &refs, 8, 900, [1; 32]).is_none(),
            "other chain"
        );

        let mut v2 = payload;
        v2[8] = 2;
        let outs2 = [p2tr(2), p2tr(3), p2tr(11), op(&v2)];
        let refs2: Vec<&[u8]> = outs2.iter().map(|v| v.as_slice()).collect();
        assert!(
            parse_recovery_tx(&[&spent], &refs2, 7, 900, [1; 32]).is_none(),
            "version"
        );

        let dup = [p2tr(2), p2tr(2), p2tr(11), op(&payload)];
        let refs3: Vec<&[u8]> = dup.iter().map(|v| v.as_slice()).collect();
        assert!(
            parse_recovery_tx(&[&spent], &refs3, 7, 900, [1; 32]).is_none(),
            "duplicate key"
        );

        let not_p2tr = [p2tr(2), vec![0x00, 0x14, 1, 2], p2tr(11), op(&payload)];
        let refs4: Vec<&[u8]> = not_p2tr.iter().map(|v| v.as_slice()).collect();
        assert!(
            parse_recovery_tx(&[&spent], &refs4, 7, 900, [1; 32]).is_none(),
            "non-P2TR key"
        );

        let two = [p2tr(2), p2tr(3), p2tr(11), op(&payload), op(&payload)];
        let refs5: Vec<&[u8]> = two.iter().map(|v| v.as_slice()).collect();
        assert!(
            parse_recovery_tx(&[&spent], &refs5, 7, 900, [1; 32]).is_none(),
            "two payloads"
        );

        let zero = encode_recovery_payload(7, 0, 0);
        let outs6 = [p2tr(11), op(&zero)];
        let refs6: Vec<&[u8]> = outs6.iter().map(|v| v.as_slice()).collect();
        assert!(
            parse_recovery_tx(&[&spent], &refs6, 7, 900, [1; 32]).is_none(),
            "no keys"
        );

        let short = [p2tr(2), op(&payload)];
        let refs7: Vec<&[u8]> = short.iter().map(|v| v.as_slice()).collect();
        assert!(
            parse_recovery_tx(&[&spent], &refs7, 7, 900, [1; 32]).is_none(),
            "missing next recovery"
        );
    }

    #[test]
    fn epochs_follow_the_recovery_chain_with_a_hard_cut() {
        let p = params();
        let a = signer(1);
        let (b, c) = ([0xbb; 32], [0xcc; 32]);
        let r0 = p.recovery.as_ref().unwrap().output_key().unwrap();
        let r1 = [0x11; 32];
        let genesis = KeyEpochs::from_genesis(&p).unwrap();
        assert!(genesis.authorizes(&a, 5_000));
        assert!(!genesis.authorizes(&b, 5_000));

        // Planned A -> B at 100 (no revocation), then B -> C at 200 revoking from 150, with
        // the recovery script rotated to r1 by the first recovery.
        let e = genesis
            .clone()
            .with_recoveries(&[rec(200, 2, r1, c, r1, 150), rec(100, 1, r0, b, r1, 0)]);
        assert_eq!(e.applied().len(), 2);
        assert!(e.authorizes(&a, 99));
        assert!(!e.authorizes(&a, 100), "cut at the recovery height");
        assert!(
            !e.authorizes(&b, 100),
            "nothing counts at the recovery height"
        );
        assert!(e.authorizes(&b, 101));
        assert!(e.authorizes(&b, 149));
        assert!(!e.authorizes(&b, 150), "revoked from 150");
        assert!(!e.authorizes(&c, 200));
        assert!(e.authorizes(&c, 201));
        assert_eq!(e.current_keys(), &[c]);
        assert_eq!(e.current_recovery_key(), Some(r1));
        assert_eq!(e.recovery_keys(), &[r0, r1, r1]);
        assert_eq!(e.all_anchor_keys(), vec![a, b, c]);

        // A record spending a retired recovery script is ignored.
        let stale = genesis
            .clone()
            .with_recoveries(&[rec(100, 1, r0, b, r1, 0), rec(150, 3, r0, c, r0, 0)]);
        assert_eq!(stale.applied().len(), 1);
        assert!(!stale.authorizes(&c, 151));

        // Revocation out of bounds (more than 1000 back, or in the future) is ignored entirely.
        let far = genesis
            .clone()
            .with_recoveries(&[rec(2000, 1, r0, b, r0, 999)]);
        assert!(far.applied().is_empty());
        let edge = genesis
            .clone()
            .with_recoveries(&[rec(2000, 1, r0, b, r0, 1000)]);
        assert_eq!(
            edge.applied().len(),
            1,
            "exactly max_revoke back is allowed"
        );
        assert!(!edge.authorizes(&a, 1000));
        assert!(edge.authorizes(&a, 999));
        let future = genesis
            .clone()
            .with_recoveries(&[rec(2000, 1, r0, b, r0, 2001)]);
        assert!(future.applied().is_empty());

        // Same block: (height, txid) order decides.
        let same = genesis.with_recoveries(&[rec(100, 9, r0, c, r0, 0), rec(100, 1, r0, b, r1, 0)]);
        assert_eq!(
            same.applied().len(),
            1,
            "the second spends r0, retired by the first"
        );
        assert_eq!(same.current_keys(), &[b]);
    }

    #[test]
    fn networks_without_anchor_keys_are_unrestricted() {
        let e = KeyEpochs::from_genesis(&AnchoringParams::default()).unwrap();
        assert!(e.is_unrestricted());
        assert!(e.authorizes(&[9; 32], 1));
        let mut p = params();
        p.recovery = None;
        assert!(KeyEpochs::from_genesis(&p).is_err());
    }

    fn amendment(y: u64, x: u64, key: u8, rec_seed: u8) -> AnchoringAmendment {
        AnchoringAmendment {
            from_l1_height: y,
            revoke_from_l1: x,
            signers: vec![SignerPolicy::new(vec![xonly(key)], 1)],
            recovery: RecoveryParams {
                keys: vec![xonly(rec_seed), xonly(rec_seed + 1)],
                threshold: 2,
                max_revoke_l1_blocks: 500,
            },
            reason: "test".into(),
        }
    }

    #[test]
    fn amendment_voids_recoveries_in_its_window_and_replaces_the_quorum() {
        let p = params();
        let a = signer(1);
        let d = signer(40);
        let (b, c, e) = ([0xbb; 32], [0xcc; 32], [0xee; 32]);
        let r0 = p.recovery.as_ref().unwrap().output_key().unwrap();
        let am = amendment(300, 150, 40, 50);
        let r_am = am.recovery.output_key().unwrap();
        let base = KeyEpochs::from_rules(&p, std::slice::from_ref(&am)).unwrap();
        // Without any recovery: A until 150, nothing in [150, 300], D from 301.
        assert!(base.authorizes(&a, 149));
        assert!(!base.authorizes(&a, 150));
        assert!(!base.authorizes(&d, 300));
        assert!(base.authorizes(&d, 301));
        assert_eq!(base.current_recovery_key(), Some(r_am));
        assert_eq!(base.max_revoke_l1_blocks(), Some(500));
        assert_eq!(base.recovery_keys(), &[r0, r_am]);
        assert_eq!(base.all_anchor_keys(), vec![a, d]);
        assert_eq!(base.amendments().len(), 1);
        assert_eq!(base.amendments()[0].hash, am.hash());

        let epochs = base.with_recoveries(&[
            // Before X: applies (A -> B at 100).
            rec(100, 1, r0, b, r0, 0),
            // Inside [X, Y], spending the script then in force: void (stolen quorum).
            rec(200, 2, r0, c, r0, 0),
            rec(300, 3, r0, c, r0, 0),
            // After Y, spending the old genesis script: ignored.
            rec(310, 4, r0, c, r0, 0),
            // After Y, spending the amendment's script: applies, revocation bound 500.
            rec(400, 5, r_am, e, r_am, 0),
        ]);
        let applied: Vec<u8> = epochs.applied().iter().map(|r| r.l1_txid[0]).collect();
        assert_eq!(applied, vec![1, 5]);
        assert!(epochs.authorizes(&b, 101));
        assert!(epochs.authorizes(&b, 149));
        assert!(
            !epochs.authorizes(&b, 150),
            "the amendment cuts the set in force at X"
        );
        assert!(!epochs.authorizes(&c, 250));
        assert!(!epochs.authorizes(&c, 350));
        assert!(epochs.authorizes(&d, 399));
        assert!(!epochs.authorizes(&d, 400));
        assert!(epochs.authorizes(&e, 401));
        assert_eq!(epochs.current_keys(), &[e]);

        // A recovery after Y revoking further back than the amendment's bound is ignored.
        let far = KeyEpochs::from_rules(&p, std::slice::from_ref(&am))
            .unwrap()
            .with_recoveries(&[rec(900, 6, r_am, e, r_am, 399)]);
        assert!(far.applied().is_empty());
        let near = KeyEpochs::from_rules(&p, std::slice::from_ref(&am))
            .unwrap()
            .with_recoveries(&[rec(900, 6, r_am, e, r_am, 400)]);
        assert_eq!(near.applied().len(), 1);

        // The window is inclusive at both ends: recoveries mined at X and at Y are void.
        for edge in [150, 300] {
            let at_edge = KeyEpochs::from_rules(&p, std::slice::from_ref(&am))
                .unwrap()
                .with_recoveries(&[rec(edge, 7, r0, c, r0, 0)]);
            assert!(at_edge.applied().is_empty(), "recovery at L1 {edge}");
        }
    }

    #[test]
    fn a_later_amendment_can_revoke_back_into_an_earlier_one() {
        let p = params();
        let a = signer(1);
        let d = signer(40);
        let f = signer(41);
        let first = amendment(300, 150, 40, 50);
        let second = amendment(600, 120, 41, 60);
        let e = KeyEpochs::from_rules(&p, &[first.clone(), second.clone()]).unwrap();
        assert!(e.authorizes(&a, 119));
        assert!(
            !e.authorizes(&a, 120),
            "the second cut reaches the genesis set"
        );
        assert!(
            !e.authorizes(&d, 301),
            "the first amendment's set never counts"
        );
        assert!(!e.authorizes(&d, 700));
        assert!(e.authorizes(&f, 601));
        assert_eq!(
            e.current_recovery_key(),
            Some(second.recovery.output_key().unwrap())
        );
        // The recovery chain resumes from the second amendment's script only.
        let r_first = first.recovery.output_key().unwrap();
        let ignored = e.with_recoveries(&[rec(700, 1, r_first, [0xbb; 32], r_first, 0)]);
        assert!(ignored.applied().is_empty());
    }

    #[test]
    fn amendment_rules_are_validated() {
        let p = params();
        let ok = amendment(300, 150, 40, 50);
        assert!(KeyEpochs::from_rules(&p, std::slice::from_ref(&ok)).is_ok());
        let mut bad = ok.clone();
        bad.revoke_from_l1 = 301;
        assert!(bad.validate().is_err(), "X > Y");
        let mut bad = ok.clone();
        bad.signers = vec![];
        assert!(bad.validate().is_err(), "no policy");
        let mut bad = ok.clone();
        bad.signers = vec![SignerPolicy::new(vec![xonly(40), xonly(40)], 1)];
        assert!(bad.validate().is_err(), "duplicate key");
        let mut bad = ok.clone();
        bad.signers = vec![SignerPolicy::new(vec![[0u8; 32]], 1)];
        assert!(bad.validate().is_err(), "invalid key");
        let mut bad = ok.clone();
        bad.signers = vec![SignerPolicy::new(vec![xonly(40)], 2)];
        assert!(bad.validate().is_err(), "2 of 1");
        let mut bad = ok.clone();
        bad.signers.push(bad.signers[0].clone());
        assert!(bad.validate().is_err(), "duplicate policy");
        let mut bad = ok.clone();
        bad.signers = (40..44)
            .map(|k| SignerPolicy::new(vec![xonly(k)], 1))
            .collect();
        assert!(bad.validate().is_err(), "4 policies");
        let mut bad = ok.clone();
        bad.signers = vec![SignerPolicy::new(vec![xonly(40), xonly(50)], 1)];
        assert!(bad.validate().is_err(), "signer key is also a recovery key");
        let mut bad = ok.clone();
        bad.recovery.threshold = 3;
        assert!(bad.validate().is_err(), "bad quorum");
        let mut bad = ok.clone();
        bad.from_l1_height = u64::from(u32::MAX) + 1;
        bad.revoke_from_l1 = 0;
        assert!(bad.validate().is_err(), "not a Bitcoin height");
        let same_y = amendment(300, 200, 41, 60);
        assert!(
            KeyEpochs::from_rules(&p, &[ok.clone(), same_y]).is_err(),
            "Y not increasing"
        );
        let earlier = amendment(200, 100, 41, 60);
        assert!(
            KeyEpochs::from_rules(&p, &[ok.clone(), earlier]).is_err(),
            "Y out of order"
        );
        assert!(
            KeyEpochs::from_rules(&AnchoringParams::default(), std::slice::from_ref(&ok)).is_err(),
            "no amendment on a network without anchoring"
        );
        // The reason is informational: it does not change the identity.
        let mut renamed = ok.clone();
        renamed.reason = "other".into();
        assert_eq!(renamed.hash(), ok.hash());
        let mut moved = ok.clone();
        moved.from_l1_height = 301;
        assert_ne!(moved.hash(), ok.hash());
        let mut threshold = ok.clone();
        threshold.signers = vec![SignerPolicy::new(vec![xonly(40), xonly(41)], 1)];
        let mut threshold2 = threshold.clone();
        threshold2.signers[0].threshold = 2;
        assert_ne!(
            threshold.hash(),
            threshold2.hash(),
            "the threshold is hashed"
        );
    }
}
