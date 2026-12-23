use crate::domain::crypto::Hash256;
use crate::domain::l1::{AnchorClaim, L2AnchorCommitment, parse_anchor_op_return_payload};
use bitcoin::blockdata::script::{Instruction, PushBytesBuf};
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, TapTweak, TweakedPublicKey, UntweakedPublicKey};
use bitcoin::locktime::absolute;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CSV, OP_DROP, OP_ENDIF, OP_IF, OP_RETURN};
use bitcoin::opcodes::{OP_FALSE, OP_TRUE};
use bitcoin::secp256k1::{self, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{
    ControlBlock, LeafVersion, Signature as TaprootSignature, TapLeafHash, TapNodeHash,
    TaprootBuilder, TaprootSpendInfo,
};
use bitcoin::{
    Address, Amount, Network, OutPoint as BtcOutPoint, Script, ScriptBuf, Sequence,
    Transaction as BtcTransaction, TxIn as BtcTxIn, TxOut as BtcTxOut, Txid, Witness,
    WitnessProgram, WitnessVersion, transaction,
};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical magic header for Qtreexo Layer 1 Peg-In `OP_RETURN` deposit commitments.
pub const PEGIN_OP_RETURN_MAGIC: [u8; 4] = *b"QPI1";

/// Dust-safe Taproot anchor output value in satoshis (BIP-341 / BIP-360 commitment output).
pub const ANCHOR_DUST_SATS: u64 = 546;

/// BIP-360 P2MR control block constants (`1 + 32*m` bytes, parity bit fixed to `1`, no internal key).
pub const P2MR_CONTROL_PARITY_BIT: u8 = 0x01;
pub const P2MR_CONTROL_BASE_SIZE: usize = 1;

/// L1 output locking policy (`TaprootP2tr` for current Bitcoin L1; `Bip360P2mr` for SegWit v2 forks).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum L1OutputMode {
    #[default]
    TaprootP2tr,
    Bip360P2mr,
}

impl FromStr for L1OutputMode {
    type Err = BitcoinL1Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "p2tr" | "taproot" | "bip341" => Ok(Self::TaprootP2tr),
            "p2mr" | "bip360" => Ok(Self::Bip360P2mr),
            other => Err(BitcoinL1Error::Script(format!(
                "invalid L1 output mode '{other}' (expected p2tr|p2mr)"
            ))),
        }
    }
}

#[derive(Debug, Error)]
pub enum BitcoinL1Error {
    #[error(
        "invalid Bitcoin L1 network name '{0}' (expected mainnet|testnet|testnet4|signet|regtest)"
    )]
    InvalidNetwork(String),
    #[error("invalid secp256k1 key material: {0}")]
    InvalidKey(String),
    #[error("invalid Bitcoin address '{0}': {1}")]
    InvalidAddress(String, String),
    #[error("CSPRNG failure: {0}")]
    Rng(String),
    #[error("Taproot script construction error: {0}")]
    Script(String),
    #[error("Taproot tree builder error: {0}")]
    TaprootTree(String),
    #[error("insufficient funding on Bitcoin L1: available {available} sats, needed {needed} sats")]
    InsufficientFunds { available: u64, needed: u64 },
    #[error("arithmetic overflow")]
    Overflow,
    #[error("sighash calculation error: {0}")]
    Sighash(String),
    #[error("invalid Bitcoin L1 witness or Taproot signature: {0}")]
    Verification(String),
}

/// Supported Bitcoin Layer 1 networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet,
    Testnet4,
    #[default]
    Signet,
    Regtest,
}

impl BitcoinNetwork {
    /// Canonical name (as accepted by `FromStr` and written in `genesis.json`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Testnet4 => "testnet4",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    pub fn to_bitcoin_network(self) -> Network {
        match self {
            Self::Mainnet => Network::Bitcoin,
            Self::Testnet => Network::Testnet,
            Self::Testnet4 => Network::Testnet4,
            Self::Signet => Network::Signet,
            Self::Regtest => Network::Regtest,
        }
    }

    pub fn default_esplora_url(self) -> &'static str {
        match self {
            Self::Mainnet => "https://mempool.space/api",
            Self::Testnet => "https://mempool.space/testnet/api",
            Self::Testnet4 => "https://mempool.space/testnet4/api",
            Self::Signet => "https://mempool.space/signet/api",
            Self::Regtest => "http://127.0.0.1:3002",
        }
    }
}

impl FromStr for BitcoinNetwork {
    type Err = BitcoinL1Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "bitcoin" => Ok(Self::Mainnet),
            "testnet" | "testnet3" => Ok(Self::Testnet),
            "testnet4" => Ok(Self::Testnet4),
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            other => Err(BitcoinL1Error::InvalidNetwork(other.to_string())),
        }
    }
}

/// Zeroizing secp256k1/BIP-340 keypair for Bitcoin L1 Taproot anchoring & vault operations.
#[derive(Clone)]
pub struct TaprootKeypair {
    secret_bytes: [u8; 32],
}

impl Zeroize for TaprootKeypair {
    fn zeroize(&mut self) {
        self.secret_bytes.zeroize();
    }
}

impl Drop for TaprootKeypair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for TaprootKeypair {}

impl fmt::Debug for TaprootKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TaprootKeypair([REDACTED])")
    }
}

impl TaprootKeypair {
    pub fn generate() -> Result<Self, BitcoinL1Error> {
        let mut bytes = [0u8; 32];
        for _ in 0..16 {
            getrandom::fill(&mut bytes).map_err(|e| BitcoinL1Error::Rng(e.to_string()))?;
            if SecretKey::from_slice(&bytes).is_ok() {
                return Ok(Self {
                    secret_bytes: bytes,
                });
            }
        }
        bytes.zeroize();
        Err(BitcoinL1Error::Rng(
            "failed to sample valid secp256k1 scalar".into(),
        ))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BitcoinL1Error> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            BitcoinL1Error::InvalidKey(format!("expected 32 bytes, got {}", bytes.len()))
        })?;
        SecretKey::from_slice(&arr).map_err(|e| BitcoinL1Error::InvalidKey(e.to_string()))?;
        Ok(Self { secret_bytes: arr })
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, BitcoinL1Error> {
        let raw =
            hex::decode(hex_str.trim()).map_err(|e| BitcoinL1Error::InvalidKey(e.to_string()))?;
        Self::from_bytes(&raw)
    }

    pub fn to_secp_keypair(
        &self,
        secp: &Secp256k1<secp256k1::All>,
    ) -> Result<Keypair, BitcoinL1Error> {
        Keypair::from_seckey_slice(secp, &self.secret_bytes)
            .map_err(|e| BitcoinL1Error::InvalidKey(e.to_string()))
    }

    /// Hex-encoded secret scalar, zeroized on drop (for exporting a freshly generated key).
    pub fn secret_hex(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(hex::encode(self.secret_bytes))
    }

    pub fn x_only_public_key(&self) -> Result<XOnlyPublicKey, BitcoinL1Error> {
        let secp = Secp256k1::new();
        let kp = self.to_secp_keypair(&secp)?;
        Ok(kp.x_only_public_key().0)
    }

    pub fn p2tr_script_pubkey(&self) -> Result<ScriptBuf, BitcoinL1Error> {
        let secp = Secp256k1::new();
        let xonly = self.x_only_public_key()?;
        Ok(ScriptBuf::new_p2tr(&secp, xonly, None))
    }

    pub fn p2tr_address(&self, network: BitcoinNetwork) -> Result<Address, BitcoinL1Error> {
        let secp = Secp256k1::new();
        let xonly = self.x_only_public_key()?;
        Ok(Address::p2tr(
            &secp,
            xonly,
            None,
            network.to_bitcoin_network(),
        ))
    }
}

/// Unspent Bitcoin L1 output used to fund anchoring or cooperative/forced Peg-Out txs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1FundingUtxo {
    pub txid: Txid,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: ScriptBuf,
}

impl L1FundingUtxo {
    pub fn to_txin(&self, sequence: Sequence) -> BtcTxIn {
        BtcTxIn {
            previous_output: BtcOutPoint {
                txid: self.txid,
                vout: self.vout,
            },
            script_sig: ScriptBuf::default(),
            sequence,
            witness: Witness::default(),
        }
    }

    pub fn to_prevout(&self) -> BtcTxOut {
        BtcTxOut {
            value: Amount::from_sat(self.value_sats),
            script_pubkey: self.script_pubkey.clone(),
        }
    }
}

/// Builds canonical 40-byte Peg-In `OP_RETURN` script:
/// `OP_RETURN ("QPI1" || chain_id_be(4B) || recipient_pk_hash(32B))`.
pub fn build_pegin_op_return_script(
    chain_id: u32,
    recipient_pk_hash: &Hash256,
) -> Result<ScriptBuf, BitcoinL1Error> {
    let mut payload = [0u8; 40];
    payload[0..4].copy_from_slice(&PEGIN_OP_RETURN_MAGIC);
    payload[4..8].copy_from_slice(&chain_id.to_be_bytes());
    payload[8..40].copy_from_slice(recipient_pk_hash);
    let push = PushBytesBuf::try_from(payload.to_vec())
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))?;
    Ok(ScriptBuf::new_op_return(push))
}

/// Parses a canonical Peg-In `OP_RETURN` script and returns the target L2 `recipient_pk_hash`
/// if its magic header and `chain_id` match.
pub fn parse_pegin_op_return_script(script: &Script, expected_chain_id: u32) -> Option<Hash256> {
    if !script.is_op_return() {
        return None;
    }
    let mut instructions = script.instructions();
    match instructions.next()? {
        Ok(Instruction::Op(op)) if op == OP_RETURN => {}
        _ => return None,
    }
    let data = match instructions.next()? {
        Ok(Instruction::PushBytes(pb)) => pb.as_bytes(),
        _ => return None,
    };
    if instructions.next().is_some() || data.len() != 40 {
        return None;
    }
    if data[0..4] != PEGIN_OP_RETURN_MAGIC {
        return None;
    }
    let parsed_chain = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if parsed_chain != expected_chain_id {
        return None;
    }
    let mut pk_hash = [0u8; 32];
    pk_hash.copy_from_slice(&data[8..40]);
    Some(pk_hash)
}

/// Parses an `OP_RETURN` v2 anchor script (`OP_RETURN <80 bytes>`) of network `chain_id`.
pub fn parse_anchor_op_return_script(script: &Script, chain_id: u32) -> Option<AnchorClaim> {
    if !script.is_op_return() {
        return None;
    }
    let mut instructions = script.instructions();
    match instructions.next()? {
        Ok(Instruction::Op(op)) if op == OP_RETURN => {}
        _ => return None,
    }
    let data = match instructions.next()? {
        Ok(Instruction::PushBytes(pb)) => pb.as_bytes(),
        _ => return None,
    };
    if instructions.next().is_some() {
        return None;
    }
    parse_anchor_op_return_payload(data, chain_id)
}

/// Parses and validates a Bitcoin address for `network`, returning its `script_pubkey` bytes.
pub fn parse_bitcoin_address_script(
    addr_str: &str,
    network: BitcoinNetwork,
) -> Result<Vec<u8>, BitcoinL1Error> {
    let parsed = Address::from_str(addr_str.trim())
        .map_err(|e| BitcoinL1Error::InvalidAddress(addr_str.to_string(), e.to_string()))?;
    let checked = parsed
        .require_network(network.to_bitcoin_network())
        .map_err(|e| BitcoinL1Error::InvalidAddress(addr_str.to_string(), e.to_string()))?;
    Ok(checked.script_pubkey().into_bytes())
}

/// P2TR address of a Peg-In vault descriptor on `network`.
pub fn vault_address(
    descriptor: &crate::domain::vault::VaultDescriptor,
    network: BitcoinNetwork,
) -> Result<String, BitcoinL1Error> {
    let spk = descriptor
        .script_pubkey()
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))?;
    Address::from_script(&ScriptBuf::from_bytes(spk), network.to_bitcoin_network())
        .map(|a| a.to_string())
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))
}

/// Address of a raw `script_pubkey` on `network` (for Esplora address queries).
pub fn script_address(
    script_pubkey: &[u8],
    network: BitcoinNetwork,
) -> Result<Address, BitcoinL1Error> {
    Address::from_script(
        &ScriptBuf::from_bytes(script_pubkey.to_vec()),
        network.to_bitcoin_network(),
    )
    .map_err(|e| BitcoinL1Error::Script(e.to_string()))
}

/// BIP-341 Taproot federation vault supporting:
/// - **Key-path**: cooperative Peg-Out / vault management by the federation internal key.
/// - **Script-path (escape hatch)**: `<timelock_blocks> OP_CSV OP_DROP <recovery_pk> OP_CHECKSIG`
///   for censorship-resistant Forced Exit after `timelock_blocks` Bitcoin L1 confirmations.
#[derive(Clone, Debug)]
pub struct TaprootVault {
    internal_key: UntweakedPublicKey,
    recovery_key: XOnlyPublicKey,
    timelock_blocks: u16,
    escape_script: ScriptBuf,
    spend_info: TaprootSpendInfo,
    control_block: ControlBlock,
    script_pubkey: ScriptBuf,
}

impl TaprootVault {
    pub fn new(
        federation_internal_key: XOnlyPublicKey,
        recovery_xonly_key: XOnlyPublicKey,
        timelock_blocks: u16,
    ) -> Result<Self, BitcoinL1Error> {
        if timelock_blocks == 0 {
            return Err(BitcoinL1Error::Script(
                "forced-exit CSV timelock must be >= 1 block".into(),
            ));
        }

        let escape_script = bitcoin::blockdata::script::Builder::new()
            .push_int(i64::from(timelock_blocks))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&recovery_xonly_key)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let secp = Secp256k1::new();
        let builder = TaprootBuilder::new()
            .add_leaf(0, escape_script.clone())
            .map_err(|e| BitcoinL1Error::TaprootTree(e.to_string()))?;
        let spend_info = builder
            .finalize(&secp, federation_internal_key)
            .map_err(|_| BitcoinL1Error::TaprootTree("incomplete taproot script tree".into()))?;

        let control_block = spend_info
            .control_block(&(escape_script.clone(), LeafVersion::TapScript))
            .ok_or_else(|| {
                BitcoinL1Error::TaprootTree("missing control block for escape script leaf".into())
            })?;
        let script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());

        Ok(Self {
            internal_key: federation_internal_key,
            recovery_key: recovery_xonly_key,
            timelock_blocks,
            escape_script,
            spend_info,
            control_block,
            script_pubkey,
        })
    }

    /// The vault of an on-chain descriptor (same derivation as `VaultDescriptor::script_pubkey`).
    pub fn from_descriptor(
        d: &crate::domain::vault::VaultDescriptor,
    ) -> Result<Self, BitcoinL1Error> {
        let key = |b: &[u8; 32]| {
            XOnlyPublicKey::from_slice(b).map_err(|e| BitcoinL1Error::Script(e.to_string()))
        };
        Self::new(
            key(&d.internal_key)?,
            key(&d.recovery_key)?,
            d.timelock_blocks,
        )
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.script_pubkey.clone()
    }

    pub fn address(&self, network: BitcoinNetwork) -> Address {
        let secp = Secp256k1::new();
        Address::p2tr(
            &secp,
            self.internal_key,
            self.spend_info.merkle_root(),
            network.to_bitcoin_network(),
        )
    }

    pub fn merkle_root(&self) -> Option<TapNodeHash> {
        self.spend_info.merkle_root()
    }

    pub fn escape_script(&self) -> &ScriptBuf {
        &self.escape_script
    }

    pub fn control_block(&self) -> &ControlBlock {
        &self.control_block
    }

    pub fn timelock_blocks(&self) -> u16 {
        self.timelock_blocks
    }

    pub fn recovery_key(&self) -> XOnlyPublicKey {
        self.recovery_key
    }

    pub fn internal_key(&self) -> XOnlyPublicKey {
        self.internal_key
    }
}

/// Builds the Tapscript commitment leaf embedding the full 112-byte Qtreexo L2 checkpoint:
/// `OP_FALSE OP_IF <112B payload> OP_ENDIF OP_TRUE`.
pub fn build_anchor_tapscript(
    commitment: &L2AnchorCommitment,
) -> Result<ScriptBuf, BitcoinL1Error> {
    let payload = PushBytesBuf::try_from(commitment.tapscript_payload().to_vec())
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))?;
    Ok(bitcoin::blockdata::script::Builder::new()
        .push_opcode(OP_FALSE)
        .push_opcode(OP_IF)
        .push_slice(payload)
        .push_opcode(OP_ENDIF)
        .push_opcode(OP_TRUE)
        .into_script())
}

/// Derives the tweaked BIP-341 P2TR `ScriptBuf` and [`TaprootSpendInfo`] committing to
/// `commitment` in leaf 0, under the NUMS internal key (R8: no anchor key owns the output).
pub fn derive_anchor_taproot_output(
    commitment: &L2AnchorCommitment,
) -> Result<(ScriptBuf, TaprootSpendInfo), BitcoinL1Error> {
    let internal_key =
        XOnlyPublicKey::from_slice(&crate::domain::anchor_recovery::NUMS_INTERNAL_KEY)
            .map_err(|e| BitcoinL1Error::InvalidKey(e.to_string()))?;
    let leaf_script = build_anchor_tapscript(commitment)?;
    let secp = Secp256k1::new();
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, leaf_script)
        .map_err(|e| BitcoinL1Error::TaprootTree(e.to_string()))?
        .finalize(&secp, internal_key)
        .map_err(|_| BitcoinL1Error::TaprootTree("incomplete anchor taproot tree".into()))?;
    let spk = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
    Ok((spk, spend_info))
}

/// Builds the 80-byte `OP_RETURN` v2 anchor script (block hash + commitment digest).
pub fn build_anchor_op_return(
    commitment: &L2AnchorCommitment,
) -> Result<ScriptBuf, BitcoinL1Error> {
    let payload = PushBytesBuf::try_from(commitment.op_return_payload().to_vec())
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))?;
    Ok(ScriptBuf::new_op_return(payload))
}

fn random_aux_32() -> Result<[u8; 32], BitcoinL1Error> {
    let mut aux = [0u8; 32];
    getrandom::fill(&mut aux).map_err(|e| BitcoinL1Error::Rng(e.to_string()))?;
    Ok(aux)
}

fn sign_taproot_key_spend_inputs(
    tx: &mut BtcTransaction,
    prevouts: &[BtcTxOut],
    signer: &TaprootKeypair,
    merkle_root: Option<TapNodeHash>,
) -> Result<(), BitcoinL1Error> {
    let secp = Secp256k1::new();
    let keypair = signer.to_secp_keypair(&secp)?;
    let tweaked = keypair.tap_tweak(&secp, merkle_root);
    let sighash_type = TapSighashType::Default;
    let prevouts_ref = Prevouts::All(prevouts);

    let mut sighashes = Vec::with_capacity(tx.input.len());
    {
        let mut cache = SighashCache::new(&*tx);
        for input_index in 0..tx.input.len() {
            let sighash = cache
                .taproot_key_spend_signature_hash(input_index, &prevouts_ref, sighash_type)
                .map_err(|e| BitcoinL1Error::Sighash(e.to_string()))?;
            sighashes.push(sighash);
        }
    }

    for (input_index, sighash) in sighashes.into_iter().enumerate() {
        let aux = random_aux_32()?;
        let msg = Message::from(sighash);
        let sig = secp.sign_schnorr_with_aux_rand(&msg, tweaked.as_keypair(), &aux);
        let tap_sig = TaprootSignature {
            signature: sig,
            sighash_type,
        };
        tx.input[input_index].witness = Witness::p2tr_key_spend(&tap_sig);
    }

    Ok(())
}

/// Builds the unsigned anchor transaction of `commitment` spending `funding` (an output of the
/// anchor signers' script, R8):
/// - Output 0: the commitment output (`ANCHOR_DUST_SATS`): a P2TR under the NUMS internal key
///   whose leaf carries the payload, or a BIP-360 P2MR in `Bip360P2mr` mode
/// - Output 1: `OP_RETURN` carrying the 80-byte v2 anchor payload (`0` sats)
/// - Output 2 (optional): change back to `change_script` if `>= ANCHOR_DUST_SATS`
pub fn build_unsigned_anchor_tx(
    mode: L1OutputMode,
    funding: &L1FundingUtxo,
    commitment: &L2AnchorCommitment,
    fee_sats: u64,
    change_script: ScriptBuf,
) -> Result<(BtcTransaction, ScriptBuf), BitcoinL1Error> {
    let required = ANCHOR_DUST_SATS
        .checked_add(fee_sats)
        .ok_or(BitcoinL1Error::Overflow)?;
    if funding.value_sats < required {
        return Err(BitcoinL1Error::InsufficientFunds {
            available: funding.value_sats,
            needed: required,
        });
    }
    let anchor_spk = match mode {
        L1OutputMode::TaprootP2tr => derive_anchor_taproot_output(commitment)?.0,
        L1OutputMode::Bip360P2mr => derive_anchor_p2mr_output(commitment)?.0,
    };
    let mut outputs = vec![
        BtcTxOut {
            value: Amount::from_sat(ANCHOR_DUST_SATS),
            script_pubkey: anchor_spk.clone(),
        },
        BtcTxOut {
            value: Amount::ZERO,
            script_pubkey: build_anchor_op_return(commitment)?,
        },
    ];
    let change_sats = funding.value_sats - required;
    if change_sats >= ANCHOR_DUST_SATS {
        outputs.push(BtcTxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_script,
        });
    }
    let tx = BtcTransaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![funding.to_txin(Sequence::ENABLE_RBF_NO_LOCKTIME)],
        output: outputs,
    };
    Ok((tx, anchor_spk))
}

/// Builds the anchor transaction of `commitment` and signs it through the `multi_a` script path
/// of `policy` (R8, PROTOCOL.md §4.2). `funding` must be an output of the policy's script, and the change
/// returns to it. `signers` are used in the given order until `threshold` valid signatures are
/// collected (the caller chooses which signers anchor, PROTOCOL.md §5.5); fewer is an error.
pub fn build_and_sign_anchor_tx(
    mode: L1OutputMode,
    policy: &crate::domain::anchor_recovery::SignerPolicy,
    signers: &[&TaprootKeypair],
    funding: &L1FundingUtxo,
    commitment: &L2AnchorCommitment,
    fee_sats: u64,
) -> Result<(BtcTransaction, ScriptBuf), BitcoinL1Error> {
    let (mut tx, anchor_spk, signatures) =
        sign_anchor_tx(mode, policy, signers, funding, commitment, fee_sats)?;
    crate::adapters::threshold_spend::finalize_input(
        &mut tx,
        0,
        &[funding.to_prevout()],
        policy,
        &signatures,
    )?;
    Ok((tx, anchor_spk))
}

/// The unsigned anchor transaction and the signatures of every key in `signers` (all must be in
/// `policy`). [`build_and_sign_anchor_tx`] finalizes it; drills use it to build an anchor with
/// fewer than `threshold` signatures, which Bitcoin rejects.
pub fn sign_anchor_tx(
    mode: L1OutputMode,
    policy: &crate::domain::anchor_recovery::SignerPolicy,
    signers: &[&TaprootKeypair],
    funding: &L1FundingUtxo,
    commitment: &L2AnchorCommitment,
    fee_sats: u64,
) -> Result<
    (
        BtcTransaction,
        ScriptBuf,
        Vec<crate::adapters::threshold_spend::QuorumSignature>,
    ),
    BitcoinL1Error,
> {
    let script = policy
        .script_pubkey()
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))?;
    if funding.script_pubkey != script {
        return Err(BitcoinL1Error::Verification(format!(
            "the funding output is not locked by the anchor signers' script {policy}"
        )));
    }
    let (tx, anchor_spk) = build_unsigned_anchor_tx(mode, funding, commitment, fee_sats, script)?;
    let msg =
        crate::adapters::threshold_spend::leaf_sighash(&tx, 0, &[funding.to_prevout()], policy)?;
    let secp = Secp256k1::new();
    let signatures = signers
        .iter()
        .map(|kp| {
            crate::adapters::threshold_spend::sign_leaf(&msg, policy, &kp.to_secp_keypair(&secp)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((tx, anchor_spk, signatures))
}

/// Verifies that `tx` contains both the exact expected commitment output (`P2TR` or `P2MR`) and `OP_RETURN`.
fn verify_anchor_tx_outputs(
    tx: &BtcTransaction,
    expected_commitment_script: &ScriptBuf,
    commitment: &L2AnchorCommitment,
    missing_output_msg: &str,
) -> Result<(), BitcoinL1Error> {
    let expected_op_return = build_anchor_op_return(commitment)?;

    let has_commit = tx
        .output
        .iter()
        .any(|o| &o.script_pubkey == expected_commitment_script);
    let has_op_return = tx
        .output
        .iter()
        .any(|o| o.script_pubkey == expected_op_return);

    if !has_commit {
        return Err(BitcoinL1Error::Verification(missing_output_msg.to_string()));
    }
    if !has_op_return {
        return Err(BitcoinL1Error::Verification(
            "transaction missing expected QTRX OP_RETURN anchor output".into(),
        ));
    }
    Ok(())
}

/// Verifies that `tx` contains both the exact BIP-341 Taproot script-tree output (NUMS
/// internal key) and the `OP_RETURN` commitment output for `commitment`.
pub fn verify_taproot_anchor_tx(
    tx: &BtcTransaction,
    commitment: &L2AnchorCommitment,
) -> Result<(), BitcoinL1Error> {
    let (expected_p2tr, _) = derive_anchor_taproot_output(commitment)?;
    verify_anchor_tx_outputs(
        tx,
        &expected_p2tr,
        commitment,
        "transaction missing expected tweaked Taproot anchor output",
    )
}

/// Builds and key-path-signs a cooperative Peg-Out settlement transaction spending federation vault
/// UTXOs (`vault_merkle_root = Some(...)` when spending from a [`TaprootVault`]).
pub fn build_and_sign_cooperative_pegout_tx(
    vault_signer: &TaprootKeypair,
    vault_merkle_root: Option<TapNodeHash>,
    funding_utxos: &[L1FundingUtxo],
    withdrawals: &[(ScriptBuf, u64)],
    fee_sats: u64,
    change_script: ScriptBuf,
) -> Result<BtcTransaction, BitcoinL1Error> {
    if funding_utxos.is_empty() || withdrawals.is_empty() {
        return Err(BitcoinL1Error::Script(
            "cooperative peg-out requires at least one funding UTXO and one withdrawal output"
                .into(),
        ));
    }

    let mut total_in = 0u64;
    for u in funding_utxos {
        total_in = total_in
            .checked_add(u.value_sats)
            .ok_or(BitcoinL1Error::Overflow)?;
    }

    let mut total_withdraw = 0u64;
    for (_, amt) in withdrawals {
        total_withdraw = total_withdraw
            .checked_add(*amt)
            .ok_or(BitcoinL1Error::Overflow)?;
    }
    let needed = total_withdraw
        .checked_add(fee_sats)
        .ok_or(BitcoinL1Error::Overflow)?;
    if total_in < needed {
        return Err(BitcoinL1Error::InsufficientFunds {
            available: total_in,
            needed,
        });
    }

    let inputs: Vec<BtcTxIn> = funding_utxos
        .iter()
        .map(|u| u.to_txin(Sequence::ENABLE_RBF_NO_LOCKTIME))
        .collect();
    let prevouts: Vec<BtcTxOut> = funding_utxos.iter().map(|u| u.to_prevout()).collect();

    let mut outputs: Vec<BtcTxOut> = withdrawals
        .iter()
        .map(|(spk, amt)| BtcTxOut {
            value: Amount::from_sat(*amt),
            script_pubkey: spk.clone(),
        })
        .collect();

    let change_sats = total_in - needed;
    if change_sats >= ANCHOR_DUST_SATS {
        outputs.push(BtcTxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_script,
        });
    }

    let mut tx = BtcTransaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: inputs,
        output: outputs,
    };

    sign_taproot_key_spend_inputs(&mut tx, &prevouts, vault_signer, vault_merkle_root)?;
    Ok(tx)
}

/// Builds and script-path-signs a unilateral Forced Exit transaction spending `vault_utxo`
/// through the BIP-112 `OP_CSV` escape-hatch leaf (signed with untweaked `recovery_signer`).
pub fn build_and_sign_forced_exit_tx(
    vault: &TaprootVault,
    recovery_signer: &TaprootKeypair,
    vault_utxo: &L1FundingUtxo,
    destination_script: ScriptBuf,
    fee_sats: u64,
) -> Result<BtcTransaction, BitcoinL1Error> {
    if vault_utxo.script_pubkey != vault.script_pubkey() {
        return Err(BitcoinL1Error::Verification(
            "vault_utxo script_pubkey does not match TaprootVault address".into(),
        ));
    }
    let min_needed = ANCHOR_DUST_SATS
        .checked_add(fee_sats)
        .ok_or(BitcoinL1Error::Overflow)?;
    if vault_utxo.value_sats < min_needed {
        return Err(BitcoinL1Error::InsufficientFunds {
            available: vault_utxo.value_sats,
            needed: min_needed,
        });
    }

    let send_sats = vault_utxo.value_sats - fee_sats;
    let sequence = Sequence::from_height(vault.timelock_blocks());
    let mut tx = BtcTransaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![vault_utxo.to_txin(sequence)],
        output: vec![BtcTxOut {
            value: Amount::from_sat(send_sats),
            script_pubkey: destination_script,
        }],
    };

    let prevouts = [vault_utxo.to_prevout()];
    let sig_bytes = sign_tapscript_input(
        &tx,
        0,
        &prevouts,
        vault.escape_script(),
        recovery_signer,
        Some(vault.recovery_key()),
    )?;
    let script_bytes = vault.escape_script().as_bytes();
    let cb_bytes = vault.control_block().serialize();
    tx.input[0].witness =
        Witness::from_slice(&[sig_bytes.as_slice(), script_bytes, cb_bytes.as_slice()]);

    Ok(tx)
}

fn sign_tapscript_input(
    tx: &BtcTransaction,
    input_index: usize,
    prevouts: &[BtcTxOut],
    tapscript: &ScriptBuf,
    signer: &TaprootKeypair,
    expected_xonly_pk: Option<XOnlyPublicKey>,
) -> Result<[u8; 64], BitcoinL1Error> {
    let leaf_hash = TapLeafHash::from_script(tapscript, LeafVersion::TapScript);
    let sighash_type = TapSighashType::Default;
    let sighash = {
        let mut cache = SighashCache::new(tx);
        cache
            .taproot_script_spend_signature_hash(
                input_index,
                &Prevouts::All(prevouts),
                leaf_hash,
                sighash_type,
            )
            .map_err(|e| BitcoinL1Error::Sighash(e.to_string()))?
    };

    let secp = Secp256k1::new();
    let kp = signer.to_secp_keypair(&secp)?;
    if let Some(expected_pk) = expected_xonly_pk
        && kp.x_only_public_key().0 != expected_pk
    {
        return Err(BitcoinL1Error::InvalidKey(
            "signer key does not match expected Tapscript key".into(),
        ));
    }
    let aux = random_aux_32()?;
    let msg = Message::from(sighash);
    let sig = secp.sign_schnorr_with_aux_rand(&msg, &kp, &aux);
    Ok(sig.serialize())
}

fn verify_tapscript_signature_and_csv(
    tx: &BtcTransaction,
    input_index: usize,
    prevouts: &[BtcTxOut],
    tapscript: &Script,
    expected_signer_pk: XOnlyPublicKey,
    sig_bytes: &[u8],
    min_csv_blocks: Option<u16>,
) -> Result<(), BitcoinL1Error> {
    let txin = tx
        .input
        .get(input_index)
        .ok_or_else(|| BitcoinL1Error::Verification("input_index out of bounds".into()))?;

    if let Some(csv_blocks) = min_csv_blocks {
        if tx.version < transaction::Version::TWO {
            return Err(BitcoinL1Error::Verification(
                "BIP-112 CSV spend requires transaction version >= 2".into(),
            ));
        }
        let required_seq = Sequence::from_height(csv_blocks);
        if !txin.sequence.is_height_locked()
            || txin.sequence.to_consensus_u32() < required_seq.to_consensus_u32()
        {
            return Err(BitcoinL1Error::Verification(
                "input nSequence does not satisfy CSV block timelock".into(),
            ));
        }
    }

    let tap_sig = TaprootSignature::from_slice(sig_bytes)
        .map_err(|e| BitcoinL1Error::Verification(e.to_string()))?;
    let schnorr_sig: schnorr::Signature = tap_sig.signature;
    let leaf_hash = TapLeafHash::from_script(tapscript, LeafVersion::TapScript);

    let mut cache = SighashCache::new(tx);
    let sighash = cache
        .taproot_script_spend_signature_hash(
            input_index,
            &Prevouts::All(prevouts),
            leaf_hash,
            tap_sig.sighash_type,
        )
        .map_err(|e| BitcoinL1Error::Sighash(e.to_string()))?;

    let secp = Secp256k1::verification_only();
    let msg = Message::from(sighash);
    secp.verify_schnorr(&schnorr_sig, &msg, &expected_signer_pk)
        .map_err(|e| BitcoinL1Error::Verification(format!("Tapscript Schnorr failed: {e}")))
}

fn extract_p2tr_output_key(script: &Script) -> Result<TweakedPublicKey, BitcoinL1Error> {
    if !script.is_p2tr() {
        return Err(BitcoinL1Error::Verification(
            "spent prevout script_pubkey is not P2TR".into(),
        ));
    }
    let xonly = XOnlyPublicKey::from_slice(&script.as_bytes()[2..34])
        .map_err(|e| BitcoinL1Error::Verification(e.to_string()))?;
    Ok(TweakedPublicKey::dangerous_assume_tweaked(xonly))
}

/// Cryptographically verifies a BIP-341 Taproot key-path witness on `tx.input[input_index]`.
pub fn verify_taproot_key_spend(
    tx: &BtcTransaction,
    input_index: usize,
    prevouts: &[BtcTxOut],
) -> Result<(), BitcoinL1Error> {
    let txin = tx
        .input
        .get(input_index)
        .ok_or_else(|| BitcoinL1Error::Verification("input_index out of bounds".into()))?;
    let prevout = prevouts
        .get(input_index)
        .ok_or_else(|| BitcoinL1Error::Verification("prevouts length mismatch".into()))?;
    let output_key = extract_p2tr_output_key(&prevout.script_pubkey)?;

    if txin.witness.len() != 1 {
        return Err(BitcoinL1Error::Verification(
            "key-path spend witness must have exactly 1 element".into(),
        ));
    }
    let sig_slice = txin
        .witness
        .nth(0)
        .ok_or_else(|| BitcoinL1Error::Verification("missing signature witness item".into()))?;
    let tap_sig = TaprootSignature::from_slice(sig_slice)
        .map_err(|e| BitcoinL1Error::Verification(e.to_string()))?;

    let mut cache = SighashCache::new(tx);
    let sighash = cache
        .taproot_key_spend_signature_hash(
            input_index,
            &Prevouts::All(prevouts),
            tap_sig.sighash_type,
        )
        .map_err(|e| BitcoinL1Error::Sighash(e.to_string()))?;

    let secp = Secp256k1::verification_only();
    let msg = Message::from(sighash);
    secp.verify_schnorr(&tap_sig.signature, &msg, &output_key.to_x_only_public_key())
        .map_err(|e| BitcoinL1Error::Verification(format!("Schnorr verification failed: {e}")))
}

/// Cryptographically verifies a BIP-341 Taproot script-path Forced Exit spend on
/// `tx.input[input_index]`: checks `tx.version >= 2`, BIP-112 `OP_CSV` `sequence`,
/// control block Merkle commitment, and BIP-340 Schnorr signature over `taproot_script_spend_signature_hash`.
pub fn verify_taproot_forced_exit_spend(
    tx: &BtcTransaction,
    input_index: usize,
    prevouts: &[BtcTxOut],
    vault: &TaprootVault,
) -> Result<(), BitcoinL1Error> {
    if tx.version < transaction::Version::TWO {
        return Err(BitcoinL1Error::Verification(
            "BIP-112 CSV forced exit requires transaction version >= 2".into(),
        ));
    }
    let txin = tx
        .input
        .get(input_index)
        .ok_or_else(|| BitcoinL1Error::Verification("input_index out of bounds".into()))?;
    let prevout = prevouts
        .get(input_index)
        .ok_or_else(|| BitcoinL1Error::Verification("prevouts length mismatch".into()))?;
    let output_key = extract_p2tr_output_key(&prevout.script_pubkey)?;

    let required_seq = Sequence::from_height(vault.timelock_blocks());
    if !txin.sequence.is_height_locked()
        || txin.sequence.to_consensus_u32() < required_seq.to_consensus_u32()
    {
        return Err(BitcoinL1Error::Verification(
            "input nSequence does not satisfy vault CSV block timelock".into(),
        ));
    }

    if txin.witness.len() != 3 {
        return Err(BitcoinL1Error::Verification(
            "forced-exit witness must contain [signature, escape_script, control_block]".into(),
        ));
    }

    let sig_bytes = txin
        .witness
        .nth(0)
        .ok_or_else(|| BitcoinL1Error::Verification("missing signature in witness".into()))?;
    let script_bytes = txin
        .witness
        .nth(1)
        .ok_or_else(|| BitcoinL1Error::Verification("missing tapscript in witness".into()))?;
    let cb_bytes = txin
        .witness
        .nth(2)
        .ok_or_else(|| BitcoinL1Error::Verification("missing control block in witness".into()))?;

    let tapscript = Script::from_bytes(script_bytes);
    if tapscript != vault.escape_script().as_script() {
        return Err(BitcoinL1Error::Verification(
            "witness tapscript does not match vault escape script".into(),
        ));
    }

    let control_block = ControlBlock::decode(cb_bytes)
        .map_err(|e| BitcoinL1Error::Verification(format!("invalid control block: {e}")))?;
    let secp = Secp256k1::verification_only();
    if !control_block.verify_taproot_commitment(&secp, output_key.to_x_only_public_key(), tapscript)
    {
        return Err(BitcoinL1Error::Verification(
            "control block failed BIP-341 Taproot commitment verification".into(),
        ));
    }

    verify_tapscript_signature_and_csv(
        tx,
        input_index,
        prevouts,
        tapscript,
        vault.recovery_key(),
        sig_bytes,
        Some(vault.timelock_blocks()),
    )
}

// ============================================================================
// BIP-360 (P2MR — Pay-to-Merkle-Root, SegWit v2, key-path-free Tapscript)
// ============================================================================

/// BIP-360 P2MR Control Block (`1 + 32*m` bytes: 32 bytes shorter than BIP-341 because there is no internal key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2mrControlBlock {
    pub leaf_version: LeafVersion,
    pub merkle_branch: Vec<TapNodeHash>,
}

impl P2mrControlBlock {
    pub fn from_taproot_control_block(cb: &ControlBlock) -> Self {
        Self {
            leaf_version: cb.leaf_version,
            merkle_branch: cb.merkle_branch.as_slice().to_vec(),
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(P2MR_CONTROL_BASE_SIZE + self.merkle_branch.len() * 32);
        out.push((self.leaf_version.to_consensus() & 0xfe) | P2MR_CONTROL_PARITY_BIT);
        for hash in &self.merkle_branch {
            out.extend_from_slice(hash.as_byte_array());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BitcoinL1Error> {
        if bytes.is_empty() || !(bytes.len() - 1).is_multiple_of(32) {
            return Err(BitcoinL1Error::Verification(
                "BIP-360 P2MR control block length must be 1 + 32*m bytes".into(),
            ));
        }
        let control = bytes[0];
        if (control & P2MR_CONTROL_PARITY_BIT) == 0 {
            return Err(BitcoinL1Error::Verification(
                "BIP-360 P2MR control block parity bit (0x01) must be 1".into(),
            ));
        }
        let leaf_version = LeafVersion::from_consensus(control & 0xfe)
            .map_err(|e| BitcoinL1Error::Verification(e.to_string()))?;

        let mut merkle_branch = Vec::with_capacity((bytes.len() - 1) / 32);
        for chunk in bytes[1..].as_chunks::<32>().0 {
            let h = TapNodeHash::from_slice(chunk)
                .map_err(|e| BitcoinL1Error::Verification(e.to_string()))?;
            merkle_branch.push(h);
        }

        Ok(Self {
            leaf_version,
            merkle_branch,
        })
    }

    pub fn compute_merkle_root(&self, script: &Script) -> TapNodeHash {
        let mut curr = TapNodeHash::from_script(script, self.leaf_version);
        for sibling in &self.merkle_branch {
            curr = TapNodeHash::from_node_hashes(curr, *sibling);
        }
        curr
    }

    pub fn verify_p2mr_commitment(
        &self,
        expected_merkle_root: TapNodeHash,
        script: &Script,
    ) -> bool {
        self.compute_merkle_root(script) == expected_merkle_root
    }
}

/// Builds a native SegWit v2 BIP-360 `P2MR` scriptPubKey (`OP_2 <32-byte merkle_root>`).
pub fn p2mr_script_pubkey(merkle_root: TapNodeHash) -> Result<ScriptBuf, BitcoinL1Error> {
    let program = WitnessProgram::new(WitnessVersion::V2, merkle_root.as_byte_array())
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))?;
    Ok(ScriptBuf::new_witness_program(&program))
}

/// Encodes a Bech32m BIP-360 `P2MR` address (`bc1z...` / `tb1z...` / `bcrt1z...`).
pub fn p2mr_address(
    merkle_root: TapNodeHash,
    network: BitcoinNetwork,
) -> Result<Address, BitcoinL1Error> {
    let program = WitnessProgram::new(WitnessVersion::V2, merkle_root.as_byte_array())
        .map_err(|e| BitcoinL1Error::Script(e.to_string()))?;
    Ok(Address::from_witness_program(
        program,
        network.to_bitcoin_network(),
    ))
}

/// Extracts the 32-byte MAST Merkle root from a BIP-360 `OP_2 <32B>` scriptPubKey.
pub fn extract_p2mr_merkle_root(script: &Script) -> Result<TapNodeHash, BitcoinL1Error> {
    if script.len() != 34
        || script.witness_version() != Some(WitnessVersion::V2)
        || script.as_bytes()[1] != 0x20
    {
        return Err(BitcoinL1Error::Verification(
            "spent prevout script_pubkey is not BIP-360 P2MR (SegWit v2 32-byte program)".into(),
        ));
    }
    TapNodeHash::from_slice(&script.as_bytes()[2..34])
        .map_err(|e| BitcoinL1Error::Verification(e.to_string()))
}

/// Quantum-safe key-path-free L1 vault following BIP-360 P2MR (`OP_2 <merkle_root>`):
/// - Leaf 0 (cooperative): `<federation_pk> OP_CHECKSIG`
/// - Leaf 1 (forced exit): `<timelock_blocks> OP_CSV OP_DROP <recovery_pk> OP_CHECKSIG`
#[derive(Clone, Debug)]
pub struct P2mrVault {
    federation_key: XOnlyPublicKey,
    recovery_key: XOnlyPublicKey,
    timelock_blocks: u16,
    coop_script: ScriptBuf,
    escape_script: ScriptBuf,
    merkle_root: TapNodeHash,
    coop_control_block: P2mrControlBlock,
    escape_control_block: P2mrControlBlock,
    script_pubkey: ScriptBuf,
}

impl P2mrVault {
    pub fn new(
        federation_xonly_key: XOnlyPublicKey,
        recovery_xonly_key: XOnlyPublicKey,
        timelock_blocks: u16,
    ) -> Result<Self, BitcoinL1Error> {
        if timelock_blocks == 0 {
            return Err(BitcoinL1Error::Script(
                "forced-exit CSV timelock must be >= 1 block".into(),
            ));
        }

        let coop_script = bitcoin::blockdata::script::Builder::new()
            .push_x_only_key(&federation_xonly_key)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let escape_script = bitcoin::blockdata::script::Builder::new()
            .push_int(i64::from(timelock_blocks))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&recovery_xonly_key)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let secp = Secp256k1::new();
        let spend_info = TaprootBuilder::new()
            .add_leaf(1, coop_script.clone())
            .map_err(|e| BitcoinL1Error::TaprootTree(e.to_string()))?
            .add_leaf(1, escape_script.clone())
            .map_err(|e| BitcoinL1Error::TaprootTree(e.to_string()))?
            .finalize(&secp, federation_xonly_key)
            .map_err(|_| BitcoinL1Error::TaprootTree("incomplete P2MR script tree".into()))?;

        let merkle_root = spend_info.merkle_root().ok_or_else(|| {
            BitcoinL1Error::TaprootTree("P2MR vault tree must yield a merkle root".into())
        })?;

        let raw_coop_cb = spend_info
            .control_block(&(coop_script.clone(), LeafVersion::TapScript))
            .ok_or_else(|| {
                BitcoinL1Error::TaprootTree("missing control block for P2MR coop leaf".into())
            })?;
        let raw_escape_cb = spend_info
            .control_block(&(escape_script.clone(), LeafVersion::TapScript))
            .ok_or_else(|| {
                BitcoinL1Error::TaprootTree("missing control block for P2MR escape leaf".into())
            })?;

        let script_pubkey = p2mr_script_pubkey(merkle_root)?;

        Ok(Self {
            federation_key: federation_xonly_key,
            recovery_key: recovery_xonly_key,
            timelock_blocks,
            coop_script,
            escape_script,
            merkle_root,
            coop_control_block: P2mrControlBlock::from_taproot_control_block(&raw_coop_cb),
            escape_control_block: P2mrControlBlock::from_taproot_control_block(&raw_escape_cb),
            script_pubkey,
        })
    }

    pub fn federation_key(&self) -> XOnlyPublicKey {
        self.federation_key
    }

    pub fn recovery_key(&self) -> XOnlyPublicKey {
        self.recovery_key
    }

    pub fn timelock_blocks(&self) -> u16 {
        self.timelock_blocks
    }

    pub fn merkle_root(&self) -> TapNodeHash {
        self.merkle_root
    }

    pub fn coop_script(&self) -> &ScriptBuf {
        &self.coop_script
    }

    pub fn escape_script(&self) -> &ScriptBuf {
        &self.escape_script
    }

    pub fn coop_control_block(&self) -> &P2mrControlBlock {
        &self.coop_control_block
    }

    pub fn escape_control_block(&self) -> &P2mrControlBlock {
        &self.escape_control_block
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.script_pubkey.clone()
    }

    pub fn address(&self, network: BitcoinNetwork) -> Result<Address, BitcoinL1Error> {
        p2mr_address(self.merkle_root, network)
    }
}

/// Derives a pure key-path-free BIP-360 `P2MR` anchor output (`OP_2 <TapLeafHash>`).
pub fn derive_anchor_p2mr_output(
    commitment: &L2AnchorCommitment,
) -> Result<(ScriptBuf, TapNodeHash), BitcoinL1Error> {
    let leaf_script = build_anchor_tapscript(commitment)?;
    let merkle_root = TapNodeHash::from_script(&leaf_script, LeafVersion::TapScript);
    let spk = p2mr_script_pubkey(merkle_root)?;
    Ok((spk, merkle_root))
}

/// Verifies that `tx` contains both the exact BIP-360 P2MR output (`OP_2 <TapLeafHash>`) and `OP_RETURN`.
pub fn verify_p2mr_anchor_tx(
    tx: &BtcTransaction,
    commitment: &L2AnchorCommitment,
) -> Result<(), BitcoinL1Error> {
    let (expected_p2mr, _) = derive_anchor_p2mr_output(commitment)?;
    verify_anchor_tx_outputs(
        tx,
        &expected_p2mr,
        commitment,
        "transaction missing expected BIP-360 P2MR anchor output",
    )
}

/// Builds and script-path-signs a cooperative withdrawal spending `vault_utxo` via `P2mrVault` leaf 0.
pub fn build_and_sign_p2mr_cooperative_spend(
    vault: &P2mrVault,
    fed_signer: &TaprootKeypair,
    vault_utxo: &L1FundingUtxo,
    withdrawals: &[(ScriptBuf, u64)],
    fee_sats: u64,
    change_script: ScriptBuf,
) -> Result<BtcTransaction, BitcoinL1Error> {
    if vault_utxo.script_pubkey != vault.script_pubkey() {
        return Err(BitcoinL1Error::Verification(
            "vault_utxo script_pubkey does not match P2mrVault address".into(),
        ));
    }
    if withdrawals.is_empty() {
        return Err(BitcoinL1Error::Script(
            "cooperative peg-out requires at least one withdrawal output".into(),
        ));
    }

    let mut total_withdraw = 0u64;
    for (_, amt) in withdrawals {
        total_withdraw = total_withdraw
            .checked_add(*amt)
            .ok_or(BitcoinL1Error::Overflow)?;
    }
    let needed = total_withdraw
        .checked_add(fee_sats)
        .ok_or(BitcoinL1Error::Overflow)?;
    if vault_utxo.value_sats < needed {
        return Err(BitcoinL1Error::InsufficientFunds {
            available: vault_utxo.value_sats,
            needed,
        });
    }

    let mut outputs: Vec<BtcTxOut> = withdrawals
        .iter()
        .map(|(spk, amt)| BtcTxOut {
            value: Amount::from_sat(*amt),
            script_pubkey: spk.clone(),
        })
        .collect();
    let change_sats = vault_utxo.value_sats - needed;
    if change_sats >= ANCHOR_DUST_SATS {
        outputs.push(BtcTxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_script,
        });
    }

    let mut tx = BtcTransaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![vault_utxo.to_txin(Sequence::ENABLE_RBF_NO_LOCKTIME)],
        output: outputs,
    };

    let prevouts = [vault_utxo.to_prevout()];
    let sig_bytes = sign_tapscript_input(
        &tx,
        0,
        &prevouts,
        vault.coop_script(),
        fed_signer,
        Some(vault.federation_key()),
    )?;
    let cb_bytes = vault.coop_control_block().serialize();
    tx.input[0].witness = Witness::from_slice(&[
        sig_bytes.as_slice(),
        vault.coop_script().as_bytes(),
        cb_bytes.as_slice(),
    ]);

    Ok(tx)
}

/// Builds and script-path-signs a BIP-360 P2MR unilateral Forced Exit via leaf 1 (`OP_CSV`).
pub fn build_and_sign_p2mr_forced_exit(
    vault: &P2mrVault,
    recovery_signer: &TaprootKeypair,
    vault_utxo: &L1FundingUtxo,
    destination_script: ScriptBuf,
    fee_sats: u64,
) -> Result<BtcTransaction, BitcoinL1Error> {
    if vault_utxo.script_pubkey != vault.script_pubkey() {
        return Err(BitcoinL1Error::Verification(
            "vault_utxo script_pubkey does not match P2mrVault address".into(),
        ));
    }
    let min_needed = ANCHOR_DUST_SATS
        .checked_add(fee_sats)
        .ok_or(BitcoinL1Error::Overflow)?;
    if vault_utxo.value_sats < min_needed {
        return Err(BitcoinL1Error::InsufficientFunds {
            available: vault_utxo.value_sats,
            needed: min_needed,
        });
    }

    let send_sats = vault_utxo.value_sats - fee_sats;
    let mut tx = BtcTransaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![vault_utxo.to_txin(Sequence::from_height(vault.timelock_blocks()))],
        output: vec![BtcTxOut {
            value: Amount::from_sat(send_sats),
            script_pubkey: destination_script,
        }],
    };

    let prevouts = [vault_utxo.to_prevout()];
    let sig_bytes = sign_tapscript_input(
        &tx,
        0,
        &prevouts,
        vault.escape_script(),
        recovery_signer,
        Some(vault.recovery_key()),
    )?;
    let cb_bytes = vault.escape_control_block().serialize();
    tx.input[0].witness = Witness::from_slice(&[
        sig_bytes.as_slice(),
        vault.escape_script().as_bytes(),
        cb_bytes.as_slice(),
    ]);

    Ok(tx)
}

/// Cryptographically verifies a BIP-360 `P2MR` script-path witness on `tx.input[input_index]`:
/// checks `OP_2 <32B>` Merkle root commitment using `1 + 32*m` control block (`0x01` parity bit),
/// optional BIP-112 `OP_CSV` `sequence`, and BIP-342 `taproot_script_spend_signature_hash`.
pub fn verify_p2mr_script_spend(
    tx: &BtcTransaction,
    input_index: usize,
    prevouts: &[BtcTxOut],
    expected_signer_pk: XOnlyPublicKey,
    min_csv_blocks: Option<u16>,
) -> Result<(), BitcoinL1Error> {
    let txin = tx
        .input
        .get(input_index)
        .ok_or_else(|| BitcoinL1Error::Verification("input_index out of bounds".into()))?;
    let prevout = prevouts
        .get(input_index)
        .ok_or_else(|| BitcoinL1Error::Verification("prevouts length mismatch".into()))?;
    let expected_merkle_root = extract_p2mr_merkle_root(&prevout.script_pubkey)?;

    if txin.witness.len() != 3 {
        return Err(BitcoinL1Error::Verification(
            "P2MR spend witness must contain [signature, tapscript, control_block]".into(),
        ));
    }
    let sig_bytes = txin
        .witness
        .nth(0)
        .ok_or_else(|| BitcoinL1Error::Verification("missing signature in witness".into()))?;
    let script_bytes = txin
        .witness
        .nth(1)
        .ok_or_else(|| BitcoinL1Error::Verification("missing tapscript in witness".into()))?;
    let cb_bytes = txin
        .witness
        .nth(2)
        .ok_or_else(|| BitcoinL1Error::Verification("missing control block in witness".into()))?;

    let control_block = P2mrControlBlock::decode(cb_bytes)?;
    let tapscript = Script::from_bytes(script_bytes);
    if !control_block.verify_p2mr_commitment(expected_merkle_root, tapscript) {
        return Err(BitcoinL1Error::Verification(
            "BIP-360 P2MR control block failed Merkle root commitment verification".into(),
        ));
    }

    verify_tapscript_signature_and_csv(
        tx,
        input_index,
        prevouts,
        tapscript,
        expected_signer_pk,
        sig_bytes,
        min_csv_blocks,
    )
}
