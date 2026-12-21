//! Transaction building shared by the node (`build_and_submit_*`) and remote clients
//! (`qtreexo send|peg-out --rpc-url`): coin selection, change and ML-DSA signing.
//!
//! A remote client takes its UTXOs from a node's API. The sighash commits to every spent
//! output's value and recipient, so a node that misreports them only makes the transaction
//! invalid; it cannot make the signer pay a larger fee than intended.

use crate::domain::crypto::MlDsaSecretSeed;
use crate::domain::error::DomainError;
use crate::domain::model::{OutPoint, Transaction, TxOut, UtxoEntry};

/// Inputs picked by [`select_coins`] and their total value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinSelection {
    pub inputs: Vec<(OutPoint, UtxoEntry)>,
    pub total_in: u64,
}

/// Picks coins in the given order until `needed` is covered.
pub fn select_coins(
    owned: impl IntoIterator<Item = (OutPoint, UtxoEntry)>,
    needed: u64,
) -> Result<CoinSelection, DomainError> {
    let mut inputs = Vec::new();
    let mut total_in = 0u64;
    for (op, entry) in owned {
        if total_in >= needed {
            break;
        }
        total_in = total_in
            .checked_add(entry.value)
            .ok_or(DomainError::ArithmeticOverflow)?;
        inputs.push((op, entry));
    }
    if total_in < needed || inputs.is_empty() {
        return Err(DomainError::InsufficientBalance {
            available: total_in,
            needed,
        });
    }
    Ok(CoinSelection { inputs, total_in })
}

/// Builds and signs a transaction paying `outputs` plus `fee` from `seed`'s coins in `owned`
/// (coins of other keys are skipped); any change returns to `seed`'s address.
pub fn build_signed_transfer(
    chain_id: u32,
    seed: &MlDsaSecretSeed,
    owned: impl IntoIterator<Item = (OutPoint, UtxoEntry)>,
    mut outputs: Vec<TxOut>,
    fee: u64,
) -> Result<Transaction, DomainError> {
    let sender = seed.public_key().to_pubkey_hash();
    let amount = outputs.iter().try_fold(0u64, |acc, o| {
        acc.checked_add(o.value)
            .ok_or(DomainError::ArithmeticOverflow)
    })?;
    let needed = amount
        .checked_add(fee)
        .ok_or(DomainError::ArithmeticOverflow)?;
    let selection = select_coins(
        owned
            .into_iter()
            .filter(|(_, e)| e.recipient_pk_hash == sender),
        needed,
    )?;
    let change = selection.total_in - needed;
    if change > 0 {
        outputs.push(TxOut::standard(change, sender));
    }
    let inputs = selection.inputs.iter().map(|(op, _)| op.clone()).collect();
    let mut tx = Transaction::unsigned(chain_id, inputs, outputs);
    let signers: Vec<(&MlDsaSecretSeed, &UtxoEntry)> =
        selection.inputs.iter().map(|(_, e)| (seed, e)).collect();
    tx.sign_all_inputs(&signers)?;
    Ok(tx)
}
