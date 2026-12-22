//! R7: building, partially signing and finalizing an anchor-key recovery transaction
//! (COMMITTEE_ROTATION.md §16.5).
//!
//! The recovery quorum signs offline: `build` writes a [`RecoveryPackage`] (unsigned
//! transaction plus everything needed to sign it), each recovery key holder adds its BIP-340
//! script-path signature with `sign`, and `finalize` assembles the `multi_a` witness once the
//! threshold is reached.

use crate::adapters::bitcoin_taproot::{BitcoinL1Error, L1FundingUtxo};
use crate::domain::anchor_recovery::{
    RecoveryParams, anchor_output_key, encode_recovery_payload, p2tr_script, parse_recovery_tx,
    recovery_leaf_script, recovery_spend_info,
};
use bitcoin::hashes::Hash;
use bitcoin::key::Secp256k1;
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::secp256k1::{Keypair, Message, SecretKey, XOnlyPublicKey, schnorr};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, absolute,
    transaction,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::str::FromStr;

/// Smallest value of the outputs a recovery creates (P2TR dust limit).
pub const MIN_RECOVERY_OUTPUT_SATS: u64 = 330;
pub const RECOVERY_PACKAGE_VERSION: u8 = 1;

/// The output a recovery spends.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryPrevout {
    /// Display byte order.
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

/// A recovery transaction being signed by the recovery quorum.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryPackage {
    pub version: u8,
    pub chain_id: u32,
    pub btc_network: String,
    /// Unsigned transaction (consensus hex).
    pub unsigned_tx_hex: String,
    pub prevout: RecoveryPrevout,
    /// x-only keys (hex) and threshold of the recovery script being spent.
    pub recovery_keys: Vec<String>,
    pub recovery_threshold: u8,
    /// x-only anchor keys (hex) the recovery installs.
    pub new_anchor_keys: Vec<String>,
    /// x-only keys (hex) and threshold of the next recovery script.
    pub next_recovery_keys: Vec<String>,
    pub next_recovery_threshold: u8,
    /// `0`: no revocation.
    pub revoke_from_l1: u32,
    /// Recovery x-only key (hex) -> BIP-340 signature (hex).
    #[serde(default)]
    pub signatures: BTreeMap<String, String>,
}

/// A recovery key (x-only) and its valid BIP-340 signature.
pub type RecoverySignature = ([u8; 32], [u8; 64]);

/// An output of a recovery, as shown to a custodian.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SummaryOutput {
    /// x-only anchor key (hex), or `m of n` for the next recovery script.
    pub key: String,
    pub address: String,
    pub value_sats: u64,
}

/// Human-readable review of a [`RecoveryPackage`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverySummary {
    pub chain_id: u32,
    pub btc_network: String,
    pub spent_outpoint: String,
    pub spent_address: String,
    pub spent_sats: u64,
    pub spent_quorum: String,
    pub new_anchor_outputs: Vec<SummaryOutput>,
    pub next_recovery: SummaryOutput,
    pub next_recovery_keys: Vec<String>,
    pub revoke_from_l1: Option<u64>,
    pub fee_sats: u64,
    pub signed_by: Vec<String>,
    pub threshold: u8,
}

impl std::fmt::Display for RecoverySummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "recovery of chain {:#x} on Bitcoin {}",
            self.chain_id, self.btc_network
        )?;
        writeln!(
            f,
            "  spends        {} ({} sats) at {}, recovery quorum {}",
            self.spent_outpoint, self.spent_sats, self.spent_address, self.spent_quorum
        )?;
        for o in &self.new_anchor_outputs {
            writeln!(
                f,
                "  anchor key    {} -> {} ({} sats)",
                o.key, o.address, o.value_sats
            )?;
        }
        writeln!(
            f,
            "  next recovery {} -> {} ({} sats, change)",
            self.next_recovery.key, self.next_recovery.address, self.next_recovery.value_sats
        )?;
        for k in &self.next_recovery_keys {
            writeln!(f, "                key {k}")?;
        }
        match self.revoke_from_l1 {
            Some(x) => writeln!(
                f,
                "  revokes       anchors of the replaced keys from Bitcoin height {x}"
            )?,
            None => writeln!(f, "  revokes       nothing (planned rotation)")?,
        }
        writeln!(f, "  fee           {} sats", self.fee_sats)?;
        write!(
            f,
            "  signatures    {} of {}{}",
            self.signed_by.len(),
            self.threshold,
            if self.signed_by.is_empty() {
                String::new()
            } else {
                format!(" ({})", self.signed_by.join(", "))
            }
        )
    }
}

/// What a recovery should do.
pub struct RecoveryPlan<'a> {
    pub chain_id: u32,
    pub btc_network: String,
    pub current: &'a RecoveryParams,
    pub utxo: L1FundingUtxo,
    pub new_anchor_keys: &'a [[u8; 32]],
    /// Value of each new anchor key output (funds its first anchors).
    pub anchor_output_sats: u64,
    pub next_keys: &'a [[u8; 32]],
    pub next_threshold: u8,
    pub revoke_from_l1: u32,
    pub fee_sats: u64,
}

fn err(msg: impl Into<String>) -> BitcoinL1Error {
    BitcoinL1Error::Verification(msg.into())
}

fn x_only_hex_list(keys: &[[u8; 32]]) -> Vec<String> {
    keys.iter().map(hex::encode).collect()
}

fn parse_x_only_list(keys: &[String]) -> Result<Vec<[u8; 32]>, BitcoinL1Error> {
    keys.iter()
        .map(|k| {
            let raw = hex::decode(k.trim()).map_err(|_| err("key is not hex"))?;
            let key: [u8; 32] = raw
                .try_into()
                .map_err(|_| err("x-only key must be 32 bytes"))?;
            XOnlyPublicKey::from_slice(&key).map_err(|_| err("invalid x-only key"))?;
            Ok(key)
        })
        .collect()
}

/// Builds the unsigned recovery transaction: one input (the recovery output), one P2TR output
/// per new anchor key, the change to the next recovery script and the `QRK1` `OP_RETURN`.
pub fn build_recovery_package(plan: &RecoveryPlan<'_>) -> Result<RecoveryPackage, BitcoinL1Error> {
    let current_spk = p2tr_script(&plan.current.output_key().map_err(|e| err(e.to_string()))?);
    if plan.utxo.script_pubkey != current_spk {
        return Err(err(
            "the output to spend is not locked by the recovery script in force",
        ));
    }
    let n = plan.new_anchor_keys.len();
    if n == 0 || n > crate::domain::anchor_recovery::MAX_RECOVERY_NEW_KEYS {
        return Err(err("a recovery installs 1..=3 anchor keys"));
    }
    if plan.anchor_output_sats < MIN_RECOVERY_OUTPUT_SATS {
        return Err(err("anchor key outputs must hold at least 330 sats"));
    }
    let next_spk = p2tr_script(
        &recovery_spend_info(plan.next_keys, plan.next_threshold)
            .map_err(|e| err(e.to_string()))?
            .output_key()
            .to_x_only_public_key()
            .serialize(),
    );
    let spent = (n as u64)
        .checked_mul(plan.anchor_output_sats)
        .and_then(|v| v.checked_add(plan.fee_sats))
        .ok_or(BitcoinL1Error::Overflow)?;
    let change = plan
        .utxo
        .value_sats
        .checked_sub(spent)
        .filter(|c| *c >= MIN_RECOVERY_OUTPUT_SATS)
        .ok_or(BitcoinL1Error::InsufficientFunds {
            available: plan.utxo.value_sats,
            needed: spent + MIN_RECOVERY_OUTPUT_SATS,
        })?;

    let mut output = Vec::with_capacity(n + 2);
    for key in plan.new_anchor_keys {
        output.push(TxOut {
            value: Amount::from_sat(plan.anchor_output_sats),
            script_pubkey: p2tr_script(&anchor_output_key(key).map_err(|e| err(e.to_string()))?),
        });
    }
    output.push(TxOut {
        value: Amount::from_sat(change),
        script_pubkey: next_spk,
    });
    let payload = encode_recovery_payload(plan.chain_id, n as u8, plan.revoke_from_l1);
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: bitcoin::script::Builder::new()
            .push_opcode(OP_RETURN)
            .push_slice(payload)
            .into_script(),
    });
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: plan.utxo.txid,
                vout: plan.utxo.vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output,
    };
    let pkg = RecoveryPackage {
        version: RECOVERY_PACKAGE_VERSION,
        chain_id: plan.chain_id,
        btc_network: plan.btc_network.clone(),
        unsigned_tx_hex: bitcoin::consensus::encode::serialize_hex(&tx),
        prevout: RecoveryPrevout {
            txid: plan.utxo.txid.to_string(),
            vout: plan.utxo.vout,
            value_sats: plan.utxo.value_sats,
            script_pubkey_hex: hex::encode(plan.utxo.script_pubkey.as_bytes()),
        },
        recovery_keys: x_only_hex_list(&plan.current.keys),
        recovery_threshold: plan.current.threshold,
        new_anchor_keys: x_only_hex_list(plan.new_anchor_keys),
        next_recovery_keys: x_only_hex_list(plan.next_keys),
        next_recovery_threshold: plan.next_threshold,
        revoke_from_l1: plan.revoke_from_l1,
        signatures: BTreeMap::new(),
    };
    pkg.check()?;
    Ok(pkg)
}

impl RecoveryPackage {
    pub fn unsigned_tx(&self) -> Result<Transaction, BitcoinL1Error> {
        let raw = hex::decode(&self.unsigned_tx_hex).map_err(|_| err("tx is not hex"))?;
        bitcoin::consensus::deserialize(&raw).map_err(|e| err(format!("invalid tx: {e}")))
    }

    fn prevout_txout(&self) -> Result<TxOut, BitcoinL1Error> {
        Ok(TxOut {
            value: Amount::from_sat(self.prevout.value_sats),
            script_pubkey: ScriptBuf::from_bytes(
                hex::decode(&self.prevout.script_pubkey_hex)
                    .map_err(|_| err("prevout script is not hex"))?,
            ),
        })
    }

    pub fn recovery_keys(&self) -> Result<Vec<[u8; 32]>, BitcoinL1Error> {
        parse_x_only_list(&self.recovery_keys)
    }

    fn leaf_script(&self) -> Result<ScriptBuf, BitcoinL1Error> {
        recovery_leaf_script(&self.recovery_keys()?, self.recovery_threshold)
            .map_err(|e| err(e.to_string()))
    }

    /// Consistency of the package: the transaction spends the stated output, which is locked
    /// by the stated recovery script, and carries exactly the stated recovery.
    pub fn check(&self) -> Result<(), BitcoinL1Error> {
        if self.version != RECOVERY_PACKAGE_VERSION {
            return Err(err("unknown recovery package version"));
        }
        let tx = self.unsigned_tx()?;
        let prevout = self.prevout_txout()?;
        let [input] = tx.input.as_slice() else {
            return Err(err("a recovery spends exactly one output"));
        };
        let txid = Txid::from_str(&self.prevout.txid).map_err(|_| err("invalid prevout txid"))?;
        if input.previous_output != (OutPoint::new(txid, self.prevout.vout)) {
            return Err(err("the transaction does not spend the stated output"));
        }
        let keys = self.recovery_keys()?;
        let spend_info =
            recovery_spend_info(&keys, self.recovery_threshold).map_err(|e| err(e.to_string()))?;
        let expected = p2tr_script(&spend_info.output_key().to_x_only_public_key().serialize());
        if prevout.script_pubkey != expected {
            return Err(err(
                "the spent output is not locked by the stated recovery script",
            ));
        }
        let outputs: Vec<&[u8]> = tx
            .output
            .iter()
            .map(|o| o.script_pubkey.as_bytes())
            .collect();
        let rec = parse_recovery_tx(
            &[prevout.script_pubkey.as_bytes()],
            &outputs,
            self.chain_id,
            0,
            [0; 32],
        )
        .ok_or_else(|| err("the transaction is not a recovery of this chain"))?;
        let new_keys: Vec<_> = parse_x_only_list(&self.new_anchor_keys)?
            .iter()
            .map(anchor_output_key)
            .collect::<Result<_, _>>()
            .map_err(|e| err(e.to_string()))?;
        let next = recovery_spend_info(
            &parse_x_only_list(&self.next_recovery_keys)?,
            self.next_recovery_threshold,
        )
        .map_err(|e| err(e.to_string()))?
        .output_key()
        .to_x_only_public_key()
        .serialize();
        if rec.new_anchor_keys != new_keys
            || rec.next_recovery_key != next
            || rec.revoke_from_l1 != u64::from(self.revoke_from_l1)
        {
            return Err(err("the transaction does not match the stated recovery"));
        }
        Ok(())
    }

    fn sighash(&self) -> Result<Message, BitcoinL1Error> {
        let tx = self.unsigned_tx()?;
        let prevouts = [self.prevout_txout()?];
        let leaf = TapLeafHash::from_script(&self.leaf_script()?, LeafVersion::TapScript);
        let hash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&prevouts),
                leaf,
                TapSighashType::Default,
            )
            .map_err(|e| BitcoinL1Error::Sighash(e.to_string()))?;
        Ok(Message::from_digest(hash.to_byte_array()))
    }

    /// Adds the signature of recovery key `secret` (must be one of the quorum).
    pub fn sign(&mut self, secret: &[u8; 32]) -> Result<String, BitcoinL1Error> {
        self.check()?;
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(secret).map_err(|_| err("invalid secret key"))?;
        let kp = Keypair::from_secret_key(&secp, &sk);
        let x_only = kp.x_only_public_key().0.serialize();
        if !self.recovery_keys()?.contains(&x_only) {
            return Err(err("this key is not one of the recovery quorum"));
        }
        let mut aux = [0u8; 32];
        getrandom::fill(&mut aux).map_err(|e| err(format!("no randomness: {e}")))?;
        let sig = secp.sign_schnorr_with_aux_rand(&self.sighash()?, &kp, &aux);
        let key_hex = hex::encode(x_only);
        self.signatures
            .insert(key_hex.clone(), hex::encode(sig.serialize()));
        Ok(key_hex)
    }

    /// Recovery keys (in script order) with a valid signature in the package.
    pub fn valid_signers(&self) -> Result<Vec<RecoverySignature>, BitcoinL1Error> {
        let secp = Secp256k1::verification_only();
        let msg = self.sighash()?;
        let mut out = Vec::new();
        for key in self.recovery_keys()? {
            let Some(sig_hex) = self.signatures.get(&hex::encode(key)) else {
                continue;
            };
            let raw: [u8; 64] = hex::decode(sig_hex)
                .ok()
                .and_then(|r| r.try_into().ok())
                .ok_or_else(|| err("signature must be 64 bytes of hex"))?;
            let sig = schnorr::Signature::from_slice(&raw).map_err(|_| err("bad signature"))?;
            let pk = XOnlyPublicKey::from_slice(&key).map_err(|_| err("bad key"))?;
            secp.verify_schnorr(&sig, &msg, &pk)
                .map_err(|_| err(format!("invalid signature of {}", hex::encode(key))))?;
            out.push((key, raw));
        }
        Ok(out)
    }

    /// x-only anchor keys the package installs.
    pub fn new_anchor_keys(&self) -> Result<Vec<[u8; 32]>, BitcoinL1Error> {
        parse_x_only_list(&self.new_anchor_keys)
    }

    /// What the package does, read from the transaction itself (after [`Self::check`]): what
    /// a custodian reviews before signing (R7b, §16.14.4).
    pub fn summary(&self) -> Result<RecoverySummary, BitcoinL1Error> {
        self.check()?;
        let network = crate::adapters::bitcoin_taproot::BitcoinNetwork::from_str(&self.btc_network)
            .map_err(|_| err("unknown btc_network"))?
            .to_bitcoin_network();
        let address = |script: &ScriptBuf| {
            bitcoin::Address::from_script(script, network)
                .map(|a| a.to_string())
                .map_err(|_| err("output has no address"))
        };
        let tx = self.unsigned_tx()?;
        let prevout = self.prevout_txout()?;
        let new_keys = self.new_anchor_keys()?;
        let n = new_keys.len();
        let mut new_anchor_outputs = Vec::with_capacity(n);
        for (key, out) in new_keys.iter().zip(&tx.output) {
            new_anchor_outputs.push(SummaryOutput {
                key: hex::encode(key),
                address: address(&out.script_pubkey)?,
                value_sats: out.value.to_sat(),
            });
        }
        let next = &tx.output[n];
        let out_total = tx
            .output
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value.to_sat()))
            .ok_or(BitcoinL1Error::Overflow)?;
        let signed_by = self
            .valid_signers()?
            .iter()
            .map(|(k, _)| hex::encode(k))
            .collect();
        Ok(RecoverySummary {
            chain_id: self.chain_id,
            btc_network: self.btc_network.clone(),
            spent_outpoint: format!("{}:{}", self.prevout.txid, self.prevout.vout),
            spent_address: address(&prevout.script_pubkey)?,
            spent_sats: self.prevout.value_sats,
            spent_quorum: format!(
                "{} of {}",
                self.recovery_threshold,
                self.recovery_keys.len()
            ),
            new_anchor_outputs,
            next_recovery: SummaryOutput {
                key: format!(
                    "{} of {}",
                    self.next_recovery_threshold,
                    self.next_recovery_keys.len()
                ),
                address: address(&next.script_pubkey)?,
                value_sats: next.value.to_sat(),
            },
            next_recovery_keys: self.next_recovery_keys.clone(),
            revoke_from_l1: (self.revoke_from_l1 != 0).then_some(u64::from(self.revoke_from_l1)),
            fee_sats: self
                .prevout
                .value_sats
                .checked_sub(out_total)
                .ok_or(BitcoinL1Error::Overflow)?,
            signed_by,
            threshold: self.recovery_threshold,
        })
    }

    /// The signed transaction: exactly `threshold` signatures (the first valid ones in key
    /// order; `NUMEQUAL` needs the exact count), empty pushes for the other keys.
    pub fn finalize(&self) -> Result<Transaction, BitcoinL1Error> {
        self.check()?;
        let keys = self.recovery_keys()?;
        let threshold = usize::from(self.recovery_threshold);
        let signers: Vec<_> = self.valid_signers()?.into_iter().take(threshold).collect();
        if signers.len() < threshold {
            return Err(err(format!(
                "{} of {threshold} recovery signatures",
                signers.len()
            )));
        }
        let script = self.leaf_script()?;
        let spend_info =
            recovery_spend_info(&keys, self.recovery_threshold).map_err(|e| err(e.to_string()))?;
        let control = spend_info
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .ok_or_else(|| err("no control block for the recovery leaf"))?;
        // `<k1> CHECKSIG` consumes the top of the stack: the signature of the first key goes
        // last (closest to the script).
        let mut items: Vec<Vec<u8>> = keys
            .iter()
            .rev()
            .map(|k| {
                signers
                    .iter()
                    .find(|(s, _)| s == k)
                    .map_or_else(Vec::new, |(_, sig)| sig.to_vec())
            })
            .collect();
        items.push(script.into_bytes());
        items.push(control.serialize());
        let mut tx = self.unsigned_tx()?;
        tx.input[0].witness = Witness::from_slice(&items);
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::bitcoin_taproot::TaprootKeypair;

    fn x_only(seed: u8) -> [u8; 32] {
        TaprootKeypair::from_bytes(&[seed; 32])
            .unwrap()
            .x_only_public_key()
            .unwrap()
            .serialize()
    }

    fn plan_package(revoke: u32) -> (RecoveryPackage, RecoveryParams) {
        let current = RecoveryParams {
            keys: vec![x_only(1), x_only(2), x_only(3)],
            threshold: 2,
            max_revoke_l1_blocks: 144,
        };
        let utxo = L1FundingUtxo {
            txid: Txid::from_byte_array([7; 32]),
            vout: 1,
            value_sats: 100_000,
            script_pubkey: p2tr_script(&current.output_key().unwrap()),
        };
        let pkg = build_recovery_package(&RecoveryPlan {
            chain_id: 42,
            btc_network: "regtest".into(),
            current: &current,
            utxo,
            new_anchor_keys: &[x_only(9)],
            anchor_output_sats: 10_000,
            next_keys: &[x_only(4), x_only(5)],
            next_threshold: 1,
            revoke_from_l1: revoke,
            fee_sats: 1_000,
        })
        .unwrap();
        (pkg, current)
    }

    #[test]
    fn summary_reads_the_transaction() {
        let (mut pkg, _) = plan_package(500);
        let s = pkg.summary().unwrap();
        assert_eq!(s.new_anchor_outputs.len(), 1);
        assert_eq!(s.new_anchor_outputs[0].key, hex::encode(x_only(9)));
        assert_eq!(s.new_anchor_outputs[0].value_sats, 10_000);
        assert!(s.new_anchor_outputs[0].address.starts_with("bcrt1p"));
        assert_eq!(s.next_recovery.value_sats, 100_000 - 10_000 - 1_000);
        assert_eq!(s.next_recovery.key, "1 of 2");
        assert_eq!(s.fee_sats, 1_000);
        assert_eq!(s.revoke_from_l1, Some(500));
        assert_eq!(s.spent_quorum, "2 of 3");
        assert!(s.signed_by.is_empty());
        pkg.sign(&[2; 32]).unwrap();
        let s = pkg.summary().unwrap();
        assert_eq!(s.signed_by, vec![hex::encode(x_only(2))]);
        assert!(s.to_string().contains("signatures    1 of 2"));
        // A package whose stated keys disagree with its transaction has no summary.
        pkg.new_anchor_keys = vec![hex::encode(x_only(8))];
        assert!(pkg.summary().is_err());
    }

    #[test]
    fn package_round_trips_and_finalizes_with_exactly_the_threshold() {
        let (mut pkg, _) = plan_package(500);
        let tx = pkg.unsigned_tx().unwrap();
        assert_eq!(tx.output.len(), 3);
        assert_eq!(tx.output[0].value.to_sat(), 10_000);
        assert_eq!(tx.output[1].value.to_sat(), 89_000);

        assert!(pkg.finalize().is_err(), "no signatures yet");
        assert!(pkg.sign(&[9; 32]).is_err(), "not a recovery key");
        pkg.sign(&[3; 32]).unwrap();
        assert!(pkg.finalize().is_err(), "1 of 2");
        pkg.sign(&[1; 32]).unwrap();
        pkg.sign(&[2; 32]).unwrap();

        let json = serde_json::to_string(&pkg).unwrap();
        let pkg: RecoveryPackage = serde_json::from_str(&json).unwrap();
        let tx = pkg.finalize().unwrap();
        let w: Vec<&[u8]> = tx.input[0].witness.iter().collect();
        // [sig k3, sig k2, sig k1, script, control]: k3 left out (threshold 2, key order).
        assert_eq!(w.len(), 5);
        assert!(w[0].is_empty());
        assert_eq!(w[1].len(), 64);
        assert_eq!(w[2].len(), 64);
        assert_eq!(
            w[1],
            hex::decode(&pkg.signatures[&hex::encode(x_only(2))]).unwrap()
        );
        assert_eq!(
            w[2],
            hex::decode(&pkg.signatures[&hex::encode(x_only(1))]).unwrap()
        );
    }

    #[test]
    fn tampered_packages_are_refused() {
        let (pkg, _) = plan_package(0);
        let mut bad = pkg.clone();
        bad.revoke_from_l1 = 7;
        assert!(bad.check().is_err());
        let mut bad = pkg.clone();
        bad.new_anchor_keys = vec![hex::encode(x_only(8))];
        assert!(bad.check().is_err());
        let mut bad = pkg.clone();
        bad.recovery_threshold = 1;
        assert!(bad.check().is_err(), "another script");
        let mut bad = pkg.clone();
        bad.signatures
            .insert(hex::encode(x_only(1)), hex::encode([0u8; 64]));
        assert!(bad.finalize().is_err());
    }
}
