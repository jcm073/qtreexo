use crate::domain::crypto::Hash256;
use crate::domain::l1::L2AnchorCommitment;
use bitcoin::blockdata::script::{Instruction, PushBytesBuf};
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
    Transaction as BtcTransaction, TxIn as BtcTxIn, TxOut as BtcTxOut, Txid, Witness, transaction,
};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical magic header for Qtreexo Layer 1 Peg-In `OP_RETURN` deposit commitments.
pub const PEGIN_OP_RETURN_MAGIC: [u8; 4] = *b"QPI1";

/// Dust-safe Taproot anchor output value in satoshis (BIP-341 commitment output).
pub const ANCHOR_DUST_SATS: u64 = 546;

#[derive(Debug, Error)]
pub enum BitcoinL1Error {
    #[error("invalid Bitcoin L1 network name '{0}' (expected mainnet|testnet|testnet4|signet|regtest)")]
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
        let raw = hex::decode(hex_str.trim())
            .map_err(|e| BitcoinL1Error::InvalidKey(e.to_string()))?;
        Self::from_bytes(&raw)
    }

    pub fn to_secp_keypair(
        &self,
        secp: &Secp256k1<secp256k1::All>,
    ) -> Result<Keypair, BitcoinL1Error> {
        Keypair::from_seckey_slice(secp, &self.secret_bytes)
            .map_err(|e| BitcoinL1Error::InvalidKey(e.to_string()))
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
        Ok(Address::p2tr(&secp, xonly, None, network.to_bitcoin_network()))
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
pub fn build_anchor_tapscript(commitment: &L2AnchorCommitment) -> Result<ScriptBuf, BitcoinL1Error> {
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
/// `commitment` in leaf 0 under `internal_key`.
pub fn derive_anchor_taproot_output(
    internal_key: XOnlyPublicKey,
    commitment: &L2AnchorCommitment,
) -> Result<(ScriptBuf, TaprootSpendInfo), BitcoinL1Error> {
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

/// Builds the compact 48-byte `OP_RETURN` commitment script for L2 checkpoint anchoring.
pub fn build_anchor_op_return(commitment: &L2AnchorCommitment) -> Result<ScriptBuf, BitcoinL1Error> {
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

/// Builds and signs a real BIP-340/341 Taproot transaction anchoring `commitment` on Bitcoin L1:
/// - Output 0: P2TR tweaked script committing to the 112-byte Tapscript (`ANCHOR_DUST_SATS`)
/// - Output 1: `OP_RETURN` carrying the 48-byte `L2AnchorCommitment` digest (`0` sats)
/// - Output 2 (optional): change back to `change_script` if `>= ANCHOR_DUST_SATS`
pub fn build_and_sign_taproot_anchor_tx(
    signer: &TaprootKeypair,
    signer_merkle_root: Option<TapNodeHash>,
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

    let internal_key = signer.x_only_public_key()?;
    let (anchor_spk, _spend_info) = derive_anchor_taproot_output(internal_key, commitment)?;
    let op_return_spk = build_anchor_op_return(commitment)?;

    let mut outputs = vec![
        BtcTxOut {
            value: Amount::from_sat(ANCHOR_DUST_SATS),
            script_pubkey: anchor_spk.clone(),
        },
        BtcTxOut {
            value: Amount::ZERO,
            script_pubkey: op_return_spk,
        },
    ];

    let change_sats = funding.value_sats - required;
    if change_sats >= ANCHOR_DUST_SATS {
        outputs.push(BtcTxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_script,
        });
    }

    let mut tx = BtcTransaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![funding.to_txin(Sequence::ENABLE_RBF_NO_LOCKTIME)],
        output: outputs,
    };

    let prevouts = [funding.to_prevout()];
    sign_taproot_key_spend_inputs(&mut tx, &prevouts, signer, signer_merkle_root)?;
    Ok((tx, anchor_spk))
}

/// Verifies that `tx` contains both the exact BIP-341 Taproot script-tree output and
/// `OP_RETURN` commitment output for `(internal_key, commitment)`.
pub fn verify_taproot_anchor_tx(
    tx: &BtcTransaction,
    internal_key: XOnlyPublicKey,
    commitment: &L2AnchorCommitment,
) -> Result<(), BitcoinL1Error> {
    let (expected_p2tr, _) = derive_anchor_taproot_output(internal_key, commitment)?;
    let expected_op_return = build_anchor_op_return(commitment)?;

    let has_p2tr = tx.output.iter().any(|o| o.script_pubkey == expected_p2tr);
    let has_op_return = tx
        .output
        .iter()
        .any(|o| o.script_pubkey == expected_op_return);

    if !has_p2tr {
        return Err(BitcoinL1Error::Verification(
            "transaction missing expected tweaked Taproot anchor output".into(),
        ));
    }
    if !has_op_return {
        return Err(BitcoinL1Error::Verification(
            "transaction missing expected QTRX OP_RETURN anchor output".into(),
        ));
    }
    Ok(())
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
    let leaf_hash = TapLeafHash::from_script(vault.escape_script(), LeafVersion::TapScript);
    let sighash_type = TapSighashType::Default;
    let sighash = {
        let mut cache = SighashCache::new(&tx);
        cache
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&prevouts),
                leaf_hash,
                sighash_type,
            )
            .map_err(|e| BitcoinL1Error::Sighash(e.to_string()))?
    };

    let secp = Secp256k1::new();
    let kp = recovery_signer.to_secp_keypair(&secp)?;
    if kp.x_only_public_key().0 != vault.recovery_key() {
        return Err(BitcoinL1Error::InvalidKey(
            "recovery_signer does not match TaprootVault recovery_key".into(),
        ));
    }
    let aux = random_aux_32()?;
    let msg = Message::from(sighash);
    let sig = secp.sign_schnorr_with_aux_rand(&msg, &kp, &aux);

    let sig_bytes = sig.serialize();
    let script_bytes = vault.escape_script().as_bytes();
    let cb_bytes = vault.control_block().serialize();
    tx.input[0].witness = Witness::from_slice(&[
        sig_bytes.as_slice(),
        script_bytes,
        cb_bytes.as_slice(),
    ]);

    Ok(tx)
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
    if !control_block.verify_taproot_commitment(&secp, output_key.to_x_only_public_key(), tapscript) {
        return Err(BitcoinL1Error::Verification(
            "control block failed BIP-341 Taproot commitment verification".into(),
        ));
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

    let msg = Message::from(sighash);
    secp.verify_schnorr(&schnorr_sig, &msg, &vault.recovery_key())
        .map_err(|e| BitcoinL1Error::Verification(format!("forced-exit Schnorr failed: {e}")))
}
