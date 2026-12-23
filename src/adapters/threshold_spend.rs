//! Spending an m-of-n [`SignerPolicy`] output through its `multi_a` script path (R8, PROTOCOL.md §5.1).
//!
//! One code path for every quorum: anchor signers (each anchor) and recovery custodians (each
//! recovery). A signer computes the BIP-341 script-path sighash (`SIGHASH_DEFAULT`, so the
//! signature covers every input, prevout and output), signs it with BIP-340, and the
//! coordinator assembles the witness once it holds exactly `threshold` valid signatures. There
//! is no nonce or session state: a signature is a pure function of the key and the transaction.

use crate::adapters::bitcoin_taproot::BitcoinL1Error;
use crate::domain::anchor_recovery::SignerPolicy;
use bitcoin::hashes::Hash;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::{Keypair, Message, XOnlyPublicKey, schnorr};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Transaction, TxOut, Witness};

/// An x-only key of the policy and its BIP-340 signature.
pub type QuorumSignature = ([u8; 32], [u8; 64]);

fn err(msg: impl Into<String>) -> BitcoinL1Error {
    BitcoinL1Error::Verification(msg.into())
}

/// BIP-341 script-path sighash of input `index` spending `policy`'s leaf (`SIGHASH_DEFAULT`).
pub fn leaf_sighash(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    policy: &SignerPolicy,
) -> Result<Message, BitcoinL1Error> {
    let script = policy.leaf_script().map_err(|e| err(e.to_string()))?;
    let leaf = TapLeafHash::from_script(&script, LeafVersion::TapScript);
    let hash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            index,
            &Prevouts::All(prevouts),
            leaf,
            TapSighashType::Default,
        )
        .map_err(|e| BitcoinL1Error::Sighash(e.to_string()))?;
    Ok(Message::from_digest(hash.to_byte_array()))
}

/// BIP-340 signature of `msg` by `kp` (with fresh auxiliary randomness), whose key must belong
/// to `policy`.
pub fn sign_leaf(
    msg: &Message,
    policy: &SignerPolicy,
    kp: &Keypair,
) -> Result<QuorumSignature, BitcoinL1Error> {
    let secp = Secp256k1::signing_only();
    let x_only = kp.x_only_public_key().0.serialize();
    if !policy.keys.contains(&x_only) {
        return Err(err(format!(
            "key {} is not one of the policy {policy}",
            hex::encode(x_only)
        )));
    }
    let mut aux = [0u8; 32];
    getrandom::fill(&mut aux).map_err(|e| BitcoinL1Error::Rng(e.to_string()))?;
    Ok((
        x_only,
        secp.sign_schnorr_with_aux_rand(msg, kp, &aux).serialize(),
    ))
}

/// Whether `sig` is a valid BIP-340 signature of `msg` by `key`.
pub fn verify_leaf_signature(msg: &Message, key: &[u8; 32], sig: &[u8; 64]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        XOnlyPublicKey::from_slice(key),
        schnorr::Signature::from_slice(sig),
    ) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(&sig, msg, &pk)
        .is_ok()
}

/// The script-path witness `[sig_n .. sig_1, script, control_block]` with the given signatures
/// and empty pushes for the other keys. `NUMEQUAL` needs exactly `threshold` signatures: a
/// witness with fewer (only built by drills) is invalid on Bitcoin.
pub fn multi_a_witness(
    policy: &SignerPolicy,
    signatures: &[QuorumSignature],
) -> Result<Witness, BitcoinL1Error> {
    if let Some((k, _)) = signatures.iter().find(|(k, _)| !policy.keys.contains(k)) {
        return Err(err(format!(
            "key {} is not one of the policy {policy}",
            hex::encode(k)
        )));
    }
    let script = policy.leaf_script().map_err(|e| err(e.to_string()))?;
    let control = policy
        .spend_info()
        .map_err(|e| err(e.to_string()))?
        .control_block(&(script.clone(), LeafVersion::TapScript))
        .ok_or_else(|| err("no control block for the quorum leaf"))?;
    // `<k1> CHECKSIG` consumes the top of the stack: the signature of the first key goes last
    // (closest to the script).
    let mut items: Vec<Vec<u8>> = policy
        .keys
        .iter()
        .rev()
        .map(|k| {
            signatures
                .iter()
                .find(|(s, _)| s == k)
                .map_or_else(Vec::new, |(_, sig)| sig.to_vec())
        })
        .collect();
    items.push(script.into_bytes());
    items.push(control.serialize());
    Ok(Witness::from_slice(&items))
}

/// Keeps the valid signatures of distinct policy keys, in script order.
pub fn valid_signatures(
    msg: &Message,
    policy: &SignerPolicy,
    signatures: &[QuorumSignature],
) -> Vec<QuorumSignature> {
    policy
        .keys
        .iter()
        .filter_map(|k| {
            signatures
                .iter()
                .find(|(s, sig)| s == k && verify_leaf_signature(msg, k, sig))
                .copied()
        })
        .collect()
}

/// Sets the witness of input `index` from exactly `threshold` of `signatures`, after checking
/// each one against the transaction. Which `threshold` are used is the caller's choice (the
/// order of `signatures`); extra valid signatures are left out.
pub fn finalize_input(
    tx: &mut Transaction,
    index: usize,
    prevouts: &[TxOut],
    policy: &SignerPolicy,
    signatures: &[QuorumSignature],
) -> Result<(), BitcoinL1Error> {
    let msg = leaf_sighash(tx, index, prevouts, policy)?;
    let threshold = usize::from(policy.threshold);
    let mut chosen: Vec<QuorumSignature> = Vec::with_capacity(threshold);
    for (k, sig) in signatures {
        if chosen.len() == threshold {
            break;
        }
        if policy.keys.contains(k)
            && !chosen.iter().any(|(c, _)| c == k)
            && verify_leaf_signature(&msg, k, sig)
        {
            chosen.push((*k, *sig));
        }
    }
    if chosen.len() < threshold {
        return Err(err(format!(
            "{} of {threshold} valid signatures for the policy {policy}",
            chosen.len()
        )));
    }
    let witness = multi_a_witness(policy, &chosen)?;
    tx.input
        .get_mut(index)
        .ok_or_else(|| err("no such input"))?
        .witness = witness;
    Ok(())
}

/// Checks that input `index` spends `policy`'s output through its `multi_a` leaf: the prevout
/// is the policy's script, the control block proves the leaf under its output key, and the
/// witness carries exactly `threshold` valid signatures (in key order) and empty pushes
/// elsewhere. Mirrors what Bitcoin's script interpreter accepts for this leaf.
pub fn verify_input(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    policy: &SignerPolicy,
) -> Result<(), BitcoinL1Error> {
    let script = policy.leaf_script().map_err(|e| err(e.to_string()))?;
    let spk = policy.script_pubkey().map_err(|e| err(e.to_string()))?;
    if prevouts.get(index).map(|p| &p.script_pubkey) != Some(&spk) {
        return Err(err("the prevout is not the policy's script"));
    }
    let items: Vec<&[u8]> = tx
        .input
        .get(index)
        .ok_or_else(|| err("no such input"))?
        .witness
        .iter()
        .collect();
    let n = policy.keys.len();
    if items.len() != n + 2 || items[n] != script.as_bytes() {
        return Err(err("the witness does not spend the policy's leaf"));
    }
    let control = bitcoin::taproot::ControlBlock::decode(items[n + 1])
        .map_err(|e| err(format!("control block: {e}")))?;
    let output_key =
        XOnlyPublicKey::from_slice(&policy.output_key().map_err(|e| err(e.to_string()))?)
            .map_err(|e| err(e.to_string()))?;
    if !control.verify_taproot_commitment(&Secp256k1::verification_only(), output_key, &script) {
        return Err(err("the control block does not commit to the leaf"));
    }
    let msg = leaf_sighash(tx, index, prevouts, policy)?;
    let mut valid = 0usize;
    // Witness item i holds the signature of key n-1-i.
    for (i, item) in items[..n].iter().enumerate() {
        if item.is_empty() {
            continue;
        }
        let sig: [u8; 64] = (*item)
            .try_into()
            .map_err(|_| err("a signature must be 64 bytes (SIGHASH_DEFAULT)"))?;
        if !verify_leaf_signature(&msg, &policy.keys[n - 1 - i], &sig) {
            return Err(err("invalid signature in the witness"));
        }
        valid += 1;
    }
    if valid != usize::from(policy.threshold) {
        return Err(err(format!(
            "{valid} signatures, the leaf needs exactly {}",
            policy.threshold
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::bitcoin_taproot::TaprootKeypair;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, Txid, absolute, transaction};

    fn x_only(seed: u8) -> [u8; 32] {
        TaprootKeypair::from_bytes(&[seed; 32])
            .unwrap()
            .x_only_public_key()
            .unwrap()
            .serialize()
    }

    fn kp(seed: u8) -> Keypair {
        Keypair::from_seckey_slice(&Secp256k1::new(), &[seed; 32]).unwrap()
    }

    fn spend(policy: &SignerPolicy) -> (Transaction, Vec<TxOut>) {
        let prevout = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: policy.script_pubkey().unwrap(),
        };
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: policy.script_pubkey().unwrap(),
            }],
        };
        (tx, vec![prevout])
    }

    #[test]
    fn finalizes_with_exactly_the_threshold_in_script_order() {
        let policy = SignerPolicy::new(vec![x_only(1), x_only(2), x_only(3)], 2);
        let (mut tx, prevouts) = spend(&policy);
        let msg = leaf_sighash(&tx, 0, &prevouts, &policy).unwrap();
        let s3 = sign_leaf(&msg, &policy, &kp(3)).unwrap();
        let s1 = sign_leaf(&msg, &policy, &kp(1)).unwrap();
        let s2 = sign_leaf(&msg, &policy, &kp(2)).unwrap();
        assert!(
            sign_leaf(&msg, &policy, &kp(9)).is_err(),
            "not in the policy"
        );
        assert!(verify_leaf_signature(&msg, &s1.0, &s1.1));
        assert!(!verify_leaf_signature(&msg, &s2.0, &s1.1));

        assert!(
            finalize_input(&mut tx, 0, &prevouts, &policy, &[s3]).is_err(),
            "1 of 2"
        );
        assert!(
            finalize_input(&mut tx, 0, &prevouts, &policy, &[s3, s3]).is_err(),
            "the same key twice counts once"
        );
        let forged = (s1.0, [7u8; 64]);
        assert!(
            finalize_input(&mut tx, 0, &prevouts, &policy, &[forged, s3]).is_err(),
            "an invalid signature does not count"
        );
        // The caller's order picks which threshold are used: 3 and 1, not 2.
        finalize_input(&mut tx, 0, &prevouts, &policy, &[s3, s1, s2]).unwrap();
        let w: Vec<&[u8]> = tx.input[0].witness.iter().collect();
        assert_eq!(w.len(), 5);
        assert_eq!(w[0], s3.1, "[sig k3, sig k2, sig k1, script, control]");
        assert!(w[1].is_empty());
        assert_eq!(w[2], s1.1);
        assert_eq!(w[3], policy.leaf_script().unwrap().as_bytes());
        // The control block proves the leaf under the policy's output key (NUMS internal key).
        let control = bitcoin::taproot::ControlBlock::decode(w[4]).unwrap();
        let output_key =
            bitcoin::key::XOnlyPublicKey::from_slice(&policy.output_key().unwrap()).unwrap();
        assert!(control.verify_taproot_commitment(
            &Secp256k1::verification_only(),
            output_key,
            &policy.leaf_script().unwrap()
        ));
        assert_eq!(
            control.internal_key.serialize(),
            crate::domain::anchor_recovery::NUMS_INTERNAL_KEY
        );
    }

    #[test]
    fn verify_input_accepts_exactly_the_threshold() {
        let policy = SignerPolicy::new(vec![x_only(1), x_only(2), x_only(3)], 2);
        let (mut tx, prevouts) = spend(&policy);
        let msg = leaf_sighash(&tx, 0, &prevouts, &policy).unwrap();
        let s1 = sign_leaf(&msg, &policy, &kp(1)).unwrap();
        let s2 = sign_leaf(&msg, &policy, &kp(2)).unwrap();
        tx.input[0].witness = multi_a_witness(&policy, &[s1]).unwrap();
        assert!(verify_input(&tx, 0, &prevouts, &policy).is_err(), "1 of 2");
        tx.input[0].witness = multi_a_witness(&policy, &[s1, s2]).unwrap();
        verify_input(&tx, 0, &prevouts, &policy).unwrap();
        let other = SignerPolicy::new(policy.keys.clone(), 1);
        assert!(
            verify_input(&tx, 0, &prevouts, &other).is_err(),
            "another script"
        );
        let mut swapped = tx.clone();
        swapped.input[0].witness = multi_a_witness(&policy, &[(s2.0, s1.1), (s1.0, s2.1)]).unwrap();
        assert!(
            verify_input(&swapped, 0, &prevouts, &policy).is_err(),
            "swapped signatures"
        );
    }

    #[test]
    fn verify_input_rejects_foreign_prevouts_leaves_and_extra_signatures() {
        let policy = SignerPolicy::new(vec![x_only(1), x_only(2), x_only(3)], 2);
        let (mut tx, prevouts) = spend(&policy);
        let msg = leaf_sighash(&tx, 0, &prevouts, &policy).unwrap();
        let sigs: Vec<QuorumSignature> = [1, 2, 3]
            .iter()
            .map(|&i| sign_leaf(&msg, &policy, &kp(i)).unwrap())
            .collect();
        let reason = |tx: &Transaction, prevouts: &[TxOut]| {
            verify_input(tx, 0, prevouts, &policy)
                .unwrap_err()
                .to_string()
        };

        // NUMEQUAL needs exactly m: 3 signatures fail a 2-of-3 leaf on Bitcoin.
        tx.input[0].witness = multi_a_witness(&policy, &sigs).unwrap();
        assert!(reason(&tx, &prevouts).contains("exactly 2"));

        tx.input[0].witness = multi_a_witness(&policy, &sigs[..2]).unwrap();
        verify_input(&tx, 0, &prevouts, &policy).unwrap();

        let mut foreign = prevouts.clone();
        foreign[0].script_pubkey = SignerPolicy::new(vec![x_only(4)], 1)
            .script_pubkey()
            .unwrap();
        assert!(reason(&tx, &foreign).contains("prevout"));

        // Same keys, threshold 1: another leaf and another control block.
        let other = SignerPolicy::new(policy.keys.clone(), 1);
        let other_witness = multi_a_witness(&other, &sigs[..1]).unwrap();
        let other_items: Vec<&[u8]> = other_witness.iter().collect();
        let mut items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(<[u8]>::to_vec).collect();
        let mut leaf_swapped = tx.clone();
        let mut w = items.clone();
        w[3] = other_items[3].to_vec();
        leaf_swapped.input[0].witness = Witness::from_slice(&w);
        assert!(reason(&leaf_swapped, &prevouts).contains("policy's leaf"));
        // A one-leaf tree has no Merkle path: the control block is the leaf version, the parity
        // and the internal key. Another internal key (a key-path backdoor) breaks the commitment.
        assert_eq!(items[4].len(), 33);
        items[4][1..].copy_from_slice(&x_only(5));
        tx.input[0].witness = Witness::from_slice(&items);
        assert!(reason(&tx, &prevouts).contains("control block"));
    }

    #[test]
    fn keys_outside_the_policy_are_never_used() {
        let policy = SignerPolicy::new(vec![x_only(1), x_only(2)], 1);
        let (mut tx, prevouts) = spend(&policy);
        let msg = leaf_sighash(&tx, 0, &prevouts, &policy).unwrap();
        // A valid BIP-340 signature of the same sighash by a key outside the policy.
        let outsider = (
            x_only(9),
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&msg, &kp(9))
                .serialize(),
        );
        assert!(multi_a_witness(&policy, &[outsider]).is_err());
        let s2 = sign_leaf(&msg, &policy, &kp(2)).unwrap();
        finalize_input(&mut tx, 0, &prevouts, &policy, &[outsider, s2]).unwrap();
        let w: Vec<&[u8]> = tx.input[0].witness.iter().collect();
        assert_eq!(w[0], s2.1, "[sig k2, sig k1, ...]: only k2 signed");
        assert!(w[1].is_empty());
        verify_input(&tx, 0, &prevouts, &policy).unwrap();
    }

    #[test]
    fn a_signature_covers_the_whole_transaction() {
        let policy = SignerPolicy::new(vec![x_only(1), x_only(2)], 1);
        let (tx, prevouts) = spend(&policy);
        let msg = leaf_sighash(&tx, 0, &prevouts, &policy).unwrap();
        let sig = sign_leaf(&msg, &policy, &kp(1)).unwrap();
        let mut other = tx.clone();
        other.output[0].value = Amount::from_sat(1_000);
        let msg2 = leaf_sighash(&other, 0, &prevouts, &policy).unwrap();
        assert!(!verify_leaf_signature(&msg2, &sig.0, &sig.1), "outputs");
        let mut lying = prevouts.clone();
        lying[0].value = Amount::from_sat(1);
        let msg3 = leaf_sighash(&tx, 0, &lying, &policy).unwrap();
        assert!(!verify_leaf_signature(&msg3, &sig.0, &sig.1), "prevouts");
        let other_policy = SignerPolicy::new(vec![x_only(1), x_only(2)], 2);
        let msg4 = leaf_sighash(&tx, 0, &prevouts, &other_policy).unwrap();
        assert!(!verify_leaf_signature(&msg4, &sig.0, &sig.1), "leaf");
        assert_eq!(
            valid_signatures(&msg, &policy, &[sig, (x_only(2), [0; 64])]),
            vec![sig]
        );
    }
}
