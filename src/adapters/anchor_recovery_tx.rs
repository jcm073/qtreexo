//! R7: building, partially signing and finalizing an anchor-key recovery transaction
//! (COMMITTEE_ROTATION.md §16.5).
//!
//! The recovery quorum signs offline: `build` writes a [`RecoveryPackage`] (unsigned
//! transaction plus everything needed to sign it), each recovery key holder adds its BIP-340
//! script-path signature with `sign`, and `finalize` assembles the `multi_a` witness once the
//! threshold is reached.

use crate::adapters::bitcoin_taproot::{BitcoinL1Error, L1FundingUtxo};
use crate::adapters::threshold_spend;
use crate::domain::anchor_recovery::{
    MAX_ANCHOR_POLICIES, RecoveryParams, SignerPolicy, encode_recovery_payload, p2tr_script,
    parse_recovery_tx,
};
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::secp256k1::{Message, XOnlyPublicKey};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, absolute,
    transaction,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::str::FromStr;

/// Smallest value of the outputs a recovery creates (P2TR dust limit).
pub const MIN_RECOVERY_OUTPUT_SATS: u64 = 330;
/// Version 2 (R8): the package installs anchor signer policies, not single keys.
pub const RECOVERY_PACKAGE_VERSION: u8 = 2;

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
    /// Anchor signer policies the recovery installs (one output each, in order).
    pub new_anchor_signers: Vec<PackagePolicy>,
    /// x-only keys (hex) and threshold of the next recovery script.
    pub next_recovery_keys: Vec<String>,
    pub next_recovery_threshold: u8,
    /// `0`: no revocation.
    pub revoke_from_l1: u32,
    /// Recovery x-only key (hex) -> BIP-340 signature (hex).
    #[serde(default)]
    pub signatures: BTreeMap<String, String>,
}

/// An m-of-n policy as written in a package (x-only keys in hex, script order).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagePolicy {
    pub keys: Vec<String>,
    pub threshold: u8,
}

impl PackagePolicy {
    pub fn from_policy(p: &SignerPolicy) -> Self {
        Self {
            keys: x_only_hex_list(&p.keys),
            threshold: p.threshold,
        }
    }

    pub fn to_policy(&self) -> Result<SignerPolicy, BitcoinL1Error> {
        let policy = SignerPolicy::new(parse_x_only_list(&self.keys)?, self.threshold);
        match policy.fault() {
            Some(why) => Err(err(format!("anchor signer policy {}", why.as_str()))),
            None => Ok(policy),
        }
    }
}

/// A recovery key (x-only) and its valid BIP-340 signature.
pub type RecoverySignature = threshold_spend::QuorumSignature;

/// An output of a recovery, as shown to a custodian.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SummaryOutput {
    /// `m of n` of the quorum the output is locked to.
    pub quorum: String,
    /// Its x-only keys (hex), in script order.
    pub keys: Vec<String>,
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
                "  anchor signers {} -> {} ({} sats)",
                o.quorum, o.address, o.value_sats
            )?;
            for k in &o.keys {
                writeln!(f, "                 key {k}")?;
            }
        }
        writeln!(
            f,
            "  next recovery {} -> {} ({} sats, change)",
            self.next_recovery.quorum, self.next_recovery.address, self.next_recovery.value_sats
        )?;
        for k in &self.next_recovery.keys {
            writeln!(f, "                 key {k}")?;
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
    pub new_anchor_signers: &'a [SignerPolicy],
    /// Value of each new anchor signer output (funds its first anchors).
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
    let n = plan.new_anchor_signers.len();
    if n == 0 || n > MAX_ANCHOR_POLICIES {
        return Err(err("a recovery installs 1..=3 anchor signer policies"));
    }
    if plan.anchor_output_sats < MIN_RECOVERY_OUTPUT_SATS {
        return Err(err("anchor signer outputs must hold at least 330 sats"));
    }
    let next_spk = SignerPolicy::new(plan.next_keys.to_vec(), plan.next_threshold)
        .script_pubkey()
        .map_err(|e| err(e.to_string()))?;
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
    for policy in plan.new_anchor_signers {
        if let Some(why) = policy.fault() {
            return Err(err(format!("anchor signer policy {}", why.as_str())));
        }
        if policy.shares_a_key_with(plan.next_keys) {
            return Err(err(
                "a key cannot be both an anchor signer and a recovery key",
            ));
        }
        output.push(TxOut {
            value: Amount::from_sat(plan.anchor_output_sats),
            script_pubkey: policy.script_pubkey().map_err(|e| err(e.to_string()))?,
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
        new_anchor_signers: plan
            .new_anchor_signers
            .iter()
            .map(PackagePolicy::from_policy)
            .collect(),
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

    /// The recovery quorum being spent, as a policy.
    pub fn recovery_policy(&self) -> Result<SignerPolicy, BitcoinL1Error> {
        Ok(SignerPolicy::new(
            self.recovery_keys()?,
            self.recovery_threshold,
        ))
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
        let expected = self
            .recovery_policy()?
            .script_pubkey()
            .map_err(|e| err(e.to_string()))?;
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
        let new_keys: Vec<_> = self
            .new_anchor_signers()?
            .iter()
            .map(SignerPolicy::output_key)
            .collect::<Result<_, _>>()
            .map_err(|e| err(e.to_string()))?;
        let next = self
            .next_recovery_policy()?
            .output_key()
            .map_err(|e| err(e.to_string()))?;
        if rec.new_anchor_keys != new_keys
            || rec.next_recovery_key != next
            || rec.revoke_from_l1 != u64::from(self.revoke_from_l1)
        {
            return Err(err("the transaction does not match the stated recovery"));
        }
        Ok(())
    }

    fn sighash(&self) -> Result<Message, BitcoinL1Error> {
        threshold_spend::leaf_sighash(
            &self.unsigned_tx()?,
            0,
            &[self.prevout_txout()?],
            &self.recovery_policy()?,
        )
    }

    /// Adds the signature of recovery key `secret` (must be one of the quorum).
    pub fn sign(&mut self, secret: &[u8; 32]) -> Result<String, BitcoinL1Error> {
        self.check()?;
        let policy = self.recovery_policy()?;
        let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(
            &bitcoin::key::Secp256k1::signing_only(),
            secret,
        )
        .map_err(|_| err("invalid secret key"))?;
        let (x_only, sig) = threshold_spend::sign_leaf(&self.sighash()?, &policy, &kp)
            .map_err(|_| err("this key is not one of the recovery quorum"))?;
        let key_hex = hex::encode(x_only);
        self.signatures.insert(key_hex.clone(), hex::encode(sig));
        Ok(key_hex)
    }

    /// Recovery keys (in script order) with a valid signature in the package.
    pub fn valid_signers(&self) -> Result<Vec<RecoverySignature>, BitcoinL1Error> {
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
            if !threshold_spend::verify_leaf_signature(&msg, &key, &raw) {
                return Err(err(format!("invalid signature of {}", hex::encode(key))));
            }
            out.push((key, raw));
        }
        Ok(out)
    }

    /// Anchor signer policies the package installs.
    pub fn new_anchor_signers(&self) -> Result<Vec<SignerPolicy>, BitcoinL1Error> {
        self.new_anchor_signers
            .iter()
            .map(PackagePolicy::to_policy)
            .collect()
    }

    /// The next recovery quorum, as a policy.
    pub fn next_recovery_policy(&self) -> Result<SignerPolicy, BitcoinL1Error> {
        Ok(SignerPolicy::new(
            parse_x_only_list(&self.next_recovery_keys)?,
            self.next_recovery_threshold,
        ))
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
        let new_signers = self.new_anchor_signers()?;
        let n = new_signers.len();
        let mut new_anchor_outputs = Vec::with_capacity(n);
        for (policy, out) in new_signers.iter().zip(&tx.output) {
            new_anchor_outputs.push(SummaryOutput {
                quorum: format!("{} of {}", policy.threshold, policy.keys.len()),
                keys: x_only_hex_list(&policy.keys),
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
                quorum: format!(
                    "{} of {}",
                    self.next_recovery_threshold,
                    self.next_recovery_keys.len()
                ),
                keys: self.next_recovery_keys.clone(),
                address: address(&next.script_pubkey)?,
                value_sats: next.value.to_sat(),
            },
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
        let threshold = usize::from(self.recovery_threshold);
        let signers = self.valid_signers()?;
        if signers.len() < threshold {
            return Err(err(format!(
                "{} of {threshold} recovery signatures",
                signers.len()
            )));
        }
        let mut tx = self.unsigned_tx()?;
        threshold_spend::finalize_input(
            &mut tx,
            0,
            &[self.prevout_txout()?],
            &self.recovery_policy()?,
            &signers,
        )?;
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::bitcoin_taproot::TaprootKeypair;
    use bitcoin::hashes::Hash;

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
            new_anchor_signers: &[SignerPolicy::new(vec![x_only(9), x_only(8), x_only(7)], 2)],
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
        assert_eq!(s.new_anchor_outputs[0].quorum, "2 of 3");
        assert_eq!(s.new_anchor_outputs[0].keys[0], hex::encode(x_only(9)));
        assert_eq!(s.new_anchor_outputs[0].value_sats, 10_000);
        assert!(s.new_anchor_outputs[0].address.starts_with("bcrt1p"));
        assert_eq!(s.next_recovery.value_sats, 100_000 - 10_000 - 1_000);
        assert_eq!(s.next_recovery.quorum, "1 of 2");
        assert_eq!(s.fee_sats, 1_000);
        assert_eq!(s.revoke_from_l1, Some(500));
        assert_eq!(s.spent_quorum, "2 of 3");
        assert!(s.signed_by.is_empty());
        pkg.sign(&[2; 32]).unwrap();
        let s = pkg.summary().unwrap();
        assert_eq!(s.signed_by, vec![hex::encode(x_only(2))]);
        assert!(s.to_string().contains("signatures    1 of 2"));
        // A package whose stated policy disagrees with its transaction has no summary.
        pkg.new_anchor_signers[0].threshold = 1;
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
        bad.new_anchor_signers[0].keys.swap(0, 1);
        assert!(bad.check().is_err(), "another key order is another script");
        let mut bad = pkg.clone();
        bad.recovery_threshold = 1;
        assert!(bad.check().is_err(), "another script");
        let mut bad = pkg.clone();
        bad.signatures
            .insert(hex::encode(x_only(1)), hex::encode([0u8; 64]));
        assert!(bad.finalize().is_err());
    }
}
