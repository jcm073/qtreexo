use crate::domain::crypto::{Hash256, MlDsaPublicKey, MlDsaSignature};
use crate::domain::error::DomainError;
use crate::domain::l1::PegOutReceipt;
use crate::domain::mast::evaluate_mast_witness;
use crate::domain::model::{
    Block, BlockHeader, ChainTip, CommitteeConfig, InputWitness, MAX_INPUTS_PER_BLOCK,
    MAX_INPUTS_PER_TX, MAX_OUTPUTS_PER_TX, MAX_TXS_PER_BLOCK, MIN_L1_CONFIRMATIONS, OutPoint,
    PROTOCOL_VERSION, SpentUtxo, Transaction, UndoData, UtxoEntry, block_subsidy,
    compute_merkle_root, compute_stump_hash, hash_utxo,
};
use rayon::prelude::*;
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use std::collections::{HashMap, HashSet};

/// Pure output of statelessly validating a block transition against a Utreexo `Stump`.
pub struct ValidatedBlockTransition {
    pub new_stump: Stump,
    pub new_tip: ChainTip,
    pub added_utxos: Vec<(OutPoint, UtxoEntry)>,
    pub removed_utxos: Vec<OutPoint>,
    pub utreexo_adds: Vec<BitcoinNodeHash>,
    pub utreexo_spends: Vec<BitcoinNodeHash>,
    pub pegout_receipts: Vec<PegOutReceipt>,
    pub undo_data: UndoData,
}

struct SignatureCheckTask<'a> {
    tx_index: usize,
    in_index: usize,
    pk: &'a MlDsaPublicKey,
    digest: Hash256,
    sig: &'a MlDsaSignature,
}

fn collect_witness_sigs<'a>(
    tx: &'a Transaction,
    tx_index: usize,
    in_index: usize,
    entry: &UtxoEntry,
    witness: &'a InputWitness,
    spending_block_height: u64,
    sig_tasks: &mut Vec<SignatureCheckTask<'a>>,
) -> Result<(), DomainError> {
    match witness {
        InputWitness::SingleKey {
            public_key,
            signature,
        } => {
            if public_key.to_pubkey_hash() != entry.recipient_pk_hash {
                return Err(DomainError::PublicKeyHashMismatch { tx_index, in_index });
            }
            let digest = tx.signing_digest(in_index, entry.value, &entry.recipient_pk_hash)?;
            sig_tasks.push(SignatureCheckTask {
                tx_index,
                in_index,
                pk: public_key.as_ref(),
                digest,
                sig: signature.as_ref(),
            });
            Ok(())
        }
        InputWitness::MastScript(mw) => {
            let leaf_hash = mw.leaf_script.leaf_hash()?;
            let mast_digest = tx.mast_signing_digest(
                in_index,
                entry.value,
                &entry.recipient_pk_hash,
                &leaf_hash,
            )?;
            let deferred = evaluate_mast_witness(
                mw,
                &entry.recipient_pk_hash,
                entry.height,
                spending_block_height,
                mast_digest,
                tx_index,
                in_index,
            )?;
            for task in deferred {
                sig_tasks.push(SignatureCheckTask {
                    tx_index,
                    in_index,
                    pk: task.pk,
                    digest: task.digest,
                    sig: task.sig,
                });
            }
            Ok(())
        }
    }
}

/// 100% pure, I/O-free stateless Utreexo & BFT consensus engine.
///
/// Validates blocks in kilobytes of RAM using only the Utreexo `Stump`, `ChainTip`,
/// `CommitteeConfig`, and the block's `spent_utxos` + inclusion `Proof`.
/// All ML-DSA-65 verifications (committee votes + transaction inputs) run in parallel via `rayon`.
pub struct StumpValidator;

impl StumpValidator {
    /// Verifies BFT committee votes on `block` in parallel via `rayon`.
    pub fn verify_committee_quorum(
        committee: &CommitteeConfig,
        block: &Block,
    ) -> Result<(), DomainError> {
        if !committee.is_enforced() {
            return Ok(());
        }
        let n = committee.members.len();
        if n == 0 || committee.quorum_threshold > n {
            return Err(DomainError::InvalidCommitteeConfig(
                "quorum_threshold exceeds committee size",
            ));
        }
        // The votes sign the header hash, so this binds them to the committee in force: a
        // block signed by a different epoch (or for another network's committee) is foreign.
        if block.header.committee_hash != committee.committee_hash {
            return Err(DomainError::CommitteeHashMismatch {
                expected: hex::encode(committee.committee_hash),
                actual: hex::encode(block.header.committee_hash),
            });
        }
        if block.committee_votes.len() < committee.quorum_threshold {
            return Err(DomainError::InsufficientQuorum {
                actual: block.committee_votes.len(),
                required: committee.quorum_threshold,
            });
        }
        // Exactly a quorum: more signatures add no safety, only ~3.3 KB each to every block.
        if block.committee_votes.len() > committee.quorum_threshold {
            return Err(DomainError::ExcessCommitteeVotes {
                actual: block.committee_votes.len(),
                max: committee.quorum_threshold,
            });
        }

        // O(1) duplicate validator detection via bitset.
        let mut seen = vec![false; n];
        for vote in &block.committee_votes {
            let idx = vote.validator_index as usize;
            if idx >= n {
                return Err(DomainError::InvalidValidatorIndex {
                    index: vote.validator_index,
                    committee_size: n,
                });
            }
            if seen[idx] {
                return Err(DomainError::DuplicateValidatorVote(vote.validator_index));
            }
            seen[idx] = true;
        }

        let vote_digest = block.header.vote_digest();
        block.committee_votes.par_iter().try_for_each(|vote| {
            let pk = &committee.members[vote.validator_index as usize];
            pk.verify(&vote_digest, &vote.signature)
                .map_err(|_| DomainError::InvalidValidatorSignature(vote.validator_index))
        })?;

        Ok(())
    }

    /// Validates a standalone non-coinbase, non-pegin transaction (used by the Mempool).
    /// Returns the fee in satoshis on success.
    pub fn validate_standalone_tx<F>(
        tx: &Transaction,
        expected_chain_id: u32,
        lookup_utxo: F,
    ) -> Result<u64, DomainError>
    where
        F: Fn(&OutPoint) -> Option<UtxoEntry>,
    {
        Self::validate_standalone_tx_at_height(tx, expected_chain_id, u64::MAX, lookup_utxo)
    }

    /// Validates a standalone transaction targeting `spending_block_height` (enforcing MAST CLTV/CSV timelocks).
    pub fn validate_standalone_tx_at_height<F>(
        tx: &Transaction,
        expected_chain_id: u32,
        spending_block_height: u64,
        lookup_utxo: F,
    ) -> Result<u64, DomainError>
    where
        F: Fn(&OutPoint) -> Option<UtxoEntry>,
    {
        if tx.body.version != PROTOCOL_VERSION {
            return Err(DomainError::UnsupportedVersion(tx.body.version));
        }
        if tx.body.chain_id != expected_chain_id {
            return Err(DomainError::InvalidChainId {
                expected: expected_chain_id,
                actual: tx.body.chain_id,
            });
        }
        if tx.body.inputs.is_empty() || tx.body.coinbase_height.is_some() {
            return Err(DomainError::EmptyInputs { tx_index: 0 });
        }
        if tx.body.inputs.len() > MAX_INPUTS_PER_TX {
            return Err(DomainError::TooManyInputsInTx {
                tx_index: 0,
                actual: tx.body.inputs.len(),
                max: MAX_INPUTS_PER_TX,
            });
        }
        if tx.body.outputs.is_empty() {
            return Err(DomainError::EmptyOutputs { tx_index: 0 });
        }
        if tx.body.outputs.len() > MAX_OUTPUTS_PER_TX {
            return Err(DomainError::TooManyOutputsInTx {
                tx_index: 0,
                actual: tx.body.outputs.len(),
                max: MAX_OUTPUTS_PER_TX,
            });
        }
        if tx.witnesses.len() != tx.body.inputs.len() {
            return Err(DomainError::WitnessCountMismatch {
                tx_index: 0,
                inputs: tx.body.inputs.len(),
                witnesses: tx.witnesses.len(),
            });
        }

        let mut output_sum: u64 = 0;
        for (out_index, out) in tx.body.outputs.iter().enumerate() {
            if out.origin_l1.is_some() {
                return Err(DomainError::UnauthorizedPegInMint { tx_index: 0 });
            }
            if out.is_pegout() {
                out.validate_pegout_output(0, out_index)?;
            }
            if out.value == 0 {
                return Err(DomainError::ZeroAmountNotAllowed {
                    tx_index: 0,
                    out_index,
                });
            }
            output_sum = output_sum
                .checked_add(out.value)
                .ok_or(DomainError::ArithmeticOverflow)?;
        }

        let mut seen_inputs: HashSet<&OutPoint> = HashSet::with_capacity(tx.body.inputs.len());
        let mut input_sum: u64 = 0;
        let mut sig_tasks: Vec<SignatureCheckTask<'_>> = Vec::with_capacity(tx.body.inputs.len());

        for (in_index, (outpoint, witness)) in
            tx.body.inputs.iter().zip(tx.witnesses.iter()).enumerate()
        {
            if !seen_inputs.insert(outpoint) {
                return Err(DomainError::DoubleSpend(outpoint.clone()));
            }
            let entry =
                lookup_utxo(outpoint).ok_or_else(|| DomainError::UtxoNotFound(outpoint.clone()))?;

            collect_witness_sigs(
                tx,
                0,
                in_index,
                &entry,
                witness,
                spending_block_height,
                &mut sig_tasks,
            )?;

            input_sum = input_sum
                .checked_add(entry.value)
                .ok_or(DomainError::ArithmeticOverflow)?;
        }

        if input_sum < output_sum {
            return Err(DomainError::InsufficientFunds {
                tx_index: 0,
                total_in: input_sum,
                total_out: output_sum,
            });
        }

        if sig_tasks.len() > MAX_INPUTS_PER_BLOCK {
            return Err(DomainError::TooManySignaturesInBlock {
                actual: sig_tasks.len(),
                max: MAX_INPUTS_PER_BLOCK,
            });
        }

        // Parallel ML-DSA-65 verification when tx has multiple inputs.
        sig_tasks.par_iter().try_for_each(|task| {
            task.pk.verify(&task.digest, task.sig).map_err(|_| {
                DomainError::SignatureVerificationFailed {
                    tx_index: task.tx_index,
                    in_index: task.in_index,
                }
            })
        })?;

        Ok(input_sum - output_sum)
    }

    /// 100% stateless block validation against a Utreexo `Stump` (zero disk I/O).
    ///
    /// Every spent historical UTXO is supplied in `spent_utxos` and cryptographically bound
    /// to `prev_stump` via `proof`. All ML-DSA-65 signatures (committee + inputs) are verified
    /// in parallel using `rayon`.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_block_stateless(
        prev_stump: &Stump,
        prev_tip: &ChainTip,
        committee: &CommitteeConfig,
        expected_chain_id: u32,
        current_l1_height: u64,
        block: &Block,
        spent_utxos: &[SpentUtxo],
        proof: &Proof<BitcoinNodeHash>,
    ) -> Result<ValidatedBlockTransition, DomainError> {
        if block.header.chain_id != expected_chain_id {
            return Err(DomainError::InvalidChainId {
                expected: expected_chain_id,
                actual: block.header.chain_id,
            });
        }
        // The header commits to the committee update (if any); its rules need the committee
        // history and are checked by the node (`rotation::validate_included_update`).
        let expected_update_hash = match &block.committee_update {
            Some(update) => update.hash()?,
            None => [0u8; 32],
        };
        if block.header.committee_update_hash != expected_update_hash {
            return Err(DomainError::CommitteeUpdateHashMismatch);
        }
        // Same for the vault update (`vault::validate_included_vault_update`, node-side).
        let expected_vault_hash = match &block.vault_update {
            Some(update) => update.hash()?,
            None => [0u8; 32],
        };
        if block.header.vault_update_hash != expected_vault_hash {
            return Err(DomainError::VaultUpdateHashMismatch);
        }
        let expected_height = prev_tip
            .height
            .checked_add(1)
            .ok_or(DomainError::ArithmeticOverflow)?;
        if block.header.height != expected_height {
            return Err(DomainError::InvalidHeight {
                expected: expected_height,
                actual: block.header.height,
            });
        }

        if block.header.prev_block_hash != prev_tip.tip_hash {
            return Err(DomainError::InvalidPrevBlockHash {
                expected: hex::encode(prev_tip.tip_hash),
                actual: hex::encode(block.header.prev_block_hash),
            });
        }

        if prev_tip.height > 0 && block.header.timestamp < prev_tip.tip_timestamp {
            return Err(DomainError::TimestampRegression {
                previous: prev_tip.tip_timestamp,
                actual: block.header.timestamp,
            });
        }

        if prev_tip.height > 0 && block.header.l1_anchor_height < prev_tip.l1_anchor_height {
            return Err(DomainError::L1AnchorHeightRegression {
                previous: prev_tip.l1_anchor_height,
                actual: block.header.l1_anchor_height,
            });
        }
        if block.header.l1_anchor_height > current_l1_height {
            return Err(DomainError::FutureL1AnchorHeight {
                claimed: block.header.l1_anchor_height,
                observed: current_l1_height,
            });
        }
        if block.transactions.len() > MAX_TXS_PER_BLOCK {
            return Err(DomainError::TooManyTransactionsInBlock {
                actual: block.transactions.len(),
                max: MAX_TXS_PER_BLOCK,
            });
        }

        // 1. Verify BFT committee quorum first (fast DoS barrier before tx validation).
        Self::verify_committee_quorum(committee, block)?;

        // 2. Verify non-malleable Merkle root over wtxids.
        let expected_merkle = compute_merkle_root(&block.transactions)?;
        if block.header.merkle_root != expected_merkle {
            return Err(DomainError::MerkleRootMismatch {
                expected: hex::encode(expected_merkle),
                actual: hex::encode(block.header.merkle_root),
            });
        }

        // 3. Index provided historical spent UTXOs (reject duplicates in the package itself).
        let mut provided_spent: HashMap<OutPoint, UtxoEntry> =
            HashMap::with_capacity(spent_utxos.len());
        for su in spent_utxos {
            if provided_spent
                .insert(su.outpoint.clone(), su.entry.clone())
                .is_some()
            {
                return Err(DomainError::DoubleSpend(su.outpoint.clone()));
            }
        }

        // 4. Validate every transaction structurally and collect ML-DSA-65 signature tasks.
        let mut seen_txids: HashSet<Hash256> = HashSet::with_capacity(block.transactions.len());
        let mut seen_pegin_origins: HashSet<(Hash256, u32)> = HashSet::new();
        let mut spent_from_prev: HashSet<OutPoint> = HashSet::new();
        let mut spent_in_block: HashSet<OutPoint> = HashSet::new();
        let mut created_order: Vec<OutPoint> = Vec::new();
        let mut created_map: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        let mut consumed_spent_utxos: Vec<SpentUtxo> = Vec::new();
        let mut utreexo_spends: Vec<BitcoinNodeHash> = Vec::new();
        let mut sig_tasks: Vec<SignatureCheckTask<'_>> = Vec::new();

        let mut total_fees: u64 = 0;
        let mut total_block_inputs: usize = 0;
        let mut coinbase_value: Option<u64> = None;
        let mut pegout_receipts: Vec<PegOutReceipt> = Vec::new();
        let block_hash = block.hash();

        for (tx_index, tx) in block.transactions.iter().enumerate() {
            if tx.body.version != PROTOCOL_VERSION {
                return Err(DomainError::UnsupportedVersion(tx.body.version));
            }
            if tx.body.chain_id != expected_chain_id {
                return Err(DomainError::InvalidChainId {
                    expected: expected_chain_id,
                    actual: tx.body.chain_id,
                });
            }
            if tx.body.inputs.len() > MAX_INPUTS_PER_TX {
                return Err(DomainError::TooManyInputsInTx {
                    tx_index,
                    actual: tx.body.inputs.len(),
                    max: MAX_INPUTS_PER_TX,
                });
            }
            if tx.body.outputs.is_empty() {
                return Err(DomainError::EmptyOutputs { tx_index });
            }
            if tx.body.outputs.len() > MAX_OUTPUTS_PER_TX {
                return Err(DomainError::TooManyOutputsInTx {
                    tx_index,
                    actual: tx.body.outputs.len(),
                    max: MAX_OUTPUTS_PER_TX,
                });
            }
            total_block_inputs = total_block_inputs
                .checked_add(tx.body.inputs.len())
                .ok_or(DomainError::ArithmeticOverflow)?;
            if total_block_inputs > MAX_INPUTS_PER_BLOCK {
                return Err(DomainError::TooManyInputsInBlock {
                    actual: total_block_inputs,
                    max: MAX_INPUTS_PER_BLOCK,
                });
            }

            let mut output_sum: u64 = 0;
            for (out_index, out) in tx.body.outputs.iter().enumerate() {
                if out.value == 0 {
                    return Err(DomainError::ZeroAmountNotAllowed {
                        tx_index,
                        out_index,
                    });
                }
                output_sum = output_sum
                    .checked_add(out.value)
                    .ok_or(DomainError::ArithmeticOverflow)?;
            }

            let txid = tx.txid()?;
            if !seen_txids.insert(txid) {
                return Err(DomainError::DuplicateTxId { tx_index });
            }

            if tx.body.coinbase_height.is_some() {
                if tx_index != 0 {
                    return Err(DomainError::InvalidCoinbase {
                        tx_index,
                        reason: "coinbase transaction is only allowed at index 0",
                    });
                }
                if !tx.body.inputs.is_empty() || !tx.witnesses.is_empty() {
                    return Err(DomainError::InvalidCoinbase {
                        tx_index,
                        reason: "coinbase transaction must have no inputs or witnesses",
                    });
                }
                if tx.body.coinbase_height != Some(block.header.height) {
                    return Err(DomainError::InvalidCoinbase {
                        tx_index,
                        reason: "coinbase_height must match block height",
                    });
                }
                for (out_index, out) in tx.body.outputs.iter().enumerate() {
                    if out.origin_l1.is_some() {
                        return Err(DomainError::UnauthorizedPegInMint { tx_index });
                    }
                    if out.is_pegout() {
                        return Err(DomainError::InvalidPegOutOutput {
                            tx_index,
                            out_index,
                            reason: "coinbase cannot create peg-out burn output",
                        });
                    }
                }
                coinbase_value = Some(output_sum);
            } else if tx.body.inputs.is_empty() {
                // Bitcoin L1 Peg-In transaction: every output must carry a verified L1 origin
                // with at least MIN_L1_CONFIRMATIONS (6) confirmations.
                if !tx.witnesses.is_empty() {
                    return Err(DomainError::WitnessCountMismatch {
                        tx_index,
                        inputs: 0,
                        witnesses: tx.witnesses.len(),
                    });
                }
                for (out_index, out) in tx.body.outputs.iter().enumerate() {
                    if out.is_pegout() {
                        return Err(DomainError::InvalidPegOutOutput {
                            tx_index,
                            out_index,
                            reason: "peg-in transaction cannot create peg-out burn output",
                        });
                    }
                    let origin = out
                        .origin_l1
                        .as_ref()
                        .ok_or(DomainError::EmptyInputs { tx_index })?;
                    let confirmations = block
                        .header
                        .l1_anchor_height
                        .saturating_sub(origin.l1_block_height);
                    if confirmations < MIN_L1_CONFIRMATIONS {
                        return Err(DomainError::InsufficientL1Confirmations {
                            tx_index,
                            confirmations,
                            required: MIN_L1_CONFIRMATIONS,
                        });
                    }
                    let matured_at = origin
                        .l1_block_height
                        .checked_add(MIN_L1_CONFIRMATIONS)
                        .ok_or(DomainError::ArithmeticOverflow)?;
                    // Cross-block stateless anti-replay window: once an L1 height has been
                    // anchored on L2 (`prev_tip.l1_anchor_height`), deposits that already matured
                    // at or before that anchor can never be re-minted in later blocks!
                    if prev_tip.height > 0 && matured_at <= prev_tip.l1_anchor_height {
                        return Err(DomainError::StaleOrReplayedPegInOrigin {
                            tx_index,
                            matured_at,
                            prev_anchor: prev_tip.l1_anchor_height,
                        });
                    }
                    if !seen_pegin_origins.insert((origin.l1_txid, origin.l1_vout)) {
                        return Err(DomainError::DuplicatePegInOrigin {
                            l1_txid: hex::encode(origin.l1_txid),
                            l1_vout: origin.l1_vout,
                        });
                    }
                }
            } else {
                // Standard UTXO transfer transaction.
                if tx.witnesses.len() != tx.body.inputs.len() {
                    return Err(DomainError::WitnessCountMismatch {
                        tx_index,
                        inputs: tx.body.inputs.len(),
                        witnesses: tx.witnesses.len(),
                    });
                }
                for (out_index, out) in tx.body.outputs.iter().enumerate() {
                    if out.origin_l1.is_some() {
                        return Err(DomainError::UnauthorizedPegInMint { tx_index });
                    }
                    if out.is_pegout() {
                        out.validate_pegout_output(tx_index, out_index)?;
                    }
                }

                let mut input_sum: u64 = 0;
                for (in_index, (outpoint, witness)) in
                    tx.body.inputs.iter().zip(tx.witnesses.iter()).enumerate()
                {
                    if spent_from_prev.contains(outpoint) || spent_in_block.contains(outpoint) {
                        return Err(DomainError::DoubleSpend(outpoint.clone()));
                    }

                    // Support intra-block chained spends (short-circuited in Utreexo) as well as
                    // historical spends supplied in `spent_utxos`.
                    let entry = if let Some(in_block_entry) = created_map.remove(outpoint) {
                        spent_in_block.insert(outpoint.clone());
                        in_block_entry
                    } else {
                        let stored_entry = provided_spent
                            .remove(outpoint)
                            .ok_or_else(|| DomainError::UtxoNotFound(outpoint.clone()))?;
                        spent_from_prev.insert(outpoint.clone());
                        utreexo_spends.push(hash_utxo(outpoint, &stored_entry));
                        consumed_spent_utxos.push(SpentUtxo {
                            outpoint: outpoint.clone(),
                            entry: stored_entry.clone(),
                        });
                        stored_entry
                    };

                    collect_witness_sigs(
                        tx,
                        tx_index,
                        in_index,
                        &entry,
                        witness,
                        block.header.height,
                        &mut sig_tasks,
                    )?;

                    input_sum = input_sum
                        .checked_add(entry.value)
                        .ok_or(DomainError::ArithmeticOverflow)?;
                }

                if input_sum < output_sum {
                    return Err(DomainError::InsufficientFunds {
                        tx_index,
                        total_in: input_sum,
                        total_out: output_sum,
                    });
                }
                let fee = input_sum - output_sum;
                total_fees = total_fees
                    .checked_add(fee)
                    .ok_or(DomainError::ArithmeticOverflow)?;
            }

            // Stage newly created outputs (or emit Peg-Out burn receipts outside Utreexo).
            for (vout, out) in tx.body.outputs.iter().enumerate() {
                if let Some(ref pegout) = out.pegout_l1 {
                    pegout_receipts.push(PegOutReceipt {
                        l2_txid: txid,
                        l2_vout: vout as u32,
                        l2_block_height: block.header.height,
                        l2_block_hash: block_hash,
                        amount_sats: out.value,
                        l1_script_pubkey: pegout.l1_script_pubkey.clone(),
                        forced_exit: pegout.forced_exit,
                    });
                    continue;
                }
                let outpoint = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                let entry = UtxoEntry {
                    value: out.value,
                    recipient_pk_hash: out.recipient_pk_hash,
                    height: block.header.height,
                };
                created_order.push(outpoint.clone());
                created_map.insert(outpoint, entry);
            }
        }

        // Reject any unconsumed `spent_utxos` smuggled into the block package.
        if let Some((extra_op, _)) = provided_spent.into_iter().next() {
            return Err(DomainError::ExtraneousSpentUtxo(extra_op));
        }

        if let Some(cb_val) = coinbase_value {
            let max_cb = block_subsidy(block.header.height)
                .checked_add(total_fees)
                .ok_or(DomainError::ArithmeticOverflow)?;
            if cb_val > max_cb {
                return Err(DomainError::CoinbaseExceedsAllowed {
                    actual: cb_val,
                    max: max_cb,
                });
            }
        }

        if sig_tasks.len() > MAX_INPUTS_PER_BLOCK {
            return Err(DomainError::TooManySignaturesInBlock {
                actual: sig_tasks.len(),
                max: MAX_INPUTS_PER_BLOCK,
            });
        }

        // 5. Verify all transaction input ML-DSA-65 signatures in parallel via `rayon`!
        sig_tasks.par_iter().try_for_each(|task| {
            task.pk.verify(&task.digest, task.sig).map_err(|_| {
                DomainError::SignatureVerificationFailed {
                    tx_index: task.tx_index,
                    in_index: task.in_index,
                }
            })
        })?;

        // 6. Build deterministic Utreexo adds (excluding intra-block short-circuited outputs).
        let mut added_utxos = Vec::with_capacity(created_map.len());
        let mut created_outpoints = Vec::with_capacity(created_map.len());
        let mut utreexo_adds = Vec::with_capacity(created_map.len());
        for outpoint in created_order {
            if let Some(entry) = created_map.remove(&outpoint) {
                utreexo_adds.push(hash_utxo(&outpoint, &entry));
                created_outpoints.push(outpoint.clone());
                added_utxos.push((outpoint, entry));
            }
        }

        // 7. Verify Utreexo inclusion proof against `prev_stump` and check header root commitment.
        let new_stump = prev_stump
            .modify(&utreexo_adds, &utreexo_spends, proof)
            .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?;
        let expected_utreexo_root = compute_stump_hash(&new_stump)?;
        if block.header.utreexo_root_hash != expected_utreexo_root {
            return Err(DomainError::UtreexoRootMismatch {
                expected: hex::encode(expected_utreexo_root),
                actual: hex::encode(block.header.utreexo_root_hash),
            });
        }

        let mut prev_stump_bytes = Vec::new();
        prev_stump
            .serialize(&mut prev_stump_bytes)
            .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?;

        let removed_utxos: Vec<OutPoint> = consumed_spent_utxos
            .iter()
            .map(|s| s.outpoint.clone())
            .collect();

        let new_tip = ChainTip {
            height: block.header.height,
            tip_hash: block.hash(),
            tip_timestamp: block.header.timestamp,
            l1_anchor_height: block.header.l1_anchor_height,
        };

        let undo_data = UndoData {
            height: block.header.height,
            prev_tip: prev_tip.clone(),
            prev_stump_bytes,
            spent_utxos: consumed_spent_utxos,
            created_outpoints,
        };

        Ok(ValidatedBlockTransition {
            new_stump,
            new_tip,
            added_utxos,
            removed_utxos,
            utreexo_adds,
            utreexo_spends,
            pegout_receipts,
            undo_data,
        })
    }

    /// Builds a valid candidate `Block` (ready for BFT validator votes) purely in memory.
    #[allow(clippy::too_many_arguments)]
    pub fn build_candidate_block(
        prev_stump: &Stump,
        prev_tip: &ChainTip,
        expected_chain_id: u32,
        committee_hash: Hash256,
        current_l1_height: u64,
        transactions: Vec<Transaction>,
        spent_utxos: &[SpentUtxo],
        proof: &Proof<BitcoinNodeHash>,
        bitcoin_anchor_txid: Hash256,
        timestamp: u64,
    ) -> Result<Block, DomainError> {
        let next_height = prev_tip
            .height
            .checked_add(1)
            .ok_or(DomainError::ArithmeticOverflow)?;
        if prev_tip.height > 0 && timestamp < prev_tip.tip_timestamp {
            return Err(DomainError::TimestampRegression {
                previous: prev_tip.tip_timestamp,
                actual: timestamp,
            });
        }

        // Dry-run stateless validation with an open committee to compute the exact new stump hash.
        let merkle_root = compute_merkle_root(&transactions)?;
        let placeholder_header = BlockHeader {
            chain_id: expected_chain_id,
            committee_hash,
            committee_update_hash: [0u8; 32],
            vault_update_hash: [0u8; 32],
            height: next_height,
            prev_block_hash: prev_tip.tip_hash,
            merkle_root,
            utreexo_root_hash: [0u8; 32],
            bitcoin_anchor_txid,
            l1_anchor_height: current_l1_height,
            timestamp,
        };
        let mut block = Block {
            header: placeholder_header,
            transactions,
            committee_votes: Vec::new(),
            committee_update: None,
            vault_update: None,
        };

        // Compute Utreexo adds/spends & validate txs by running stateless validation up to root check:
        let (utreexo_adds, utreexo_spends) =
            Self::compute_block_leaf_delta(next_height, &block.transactions, spent_utxos)?;
        let new_stump = prev_stump
            .modify(&utreexo_adds, &utreexo_spends, proof)
            .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?;
        block.header.utreexo_root_hash = compute_stump_hash(&new_stump)?;

        // Full validation pass (open committee) to ensure candidate block satisfies every invariant.
        Self::validate_block_stateless(
            prev_stump,
            prev_tip,
            &CommitteeConfig::open_test(),
            expected_chain_id,
            current_l1_height,
            &block,
            spent_utxos,
            proof,
        )?;

        Ok(block)
    }

    /// Computes `(utreexo_adds, utreexo_spends)` respecting intra-block short-circuiting.
    pub fn compute_block_leaf_delta(
        block_height: u64,
        transactions: &[Transaction],
        spent_utxos: &[SpentUtxo],
    ) -> Result<(Vec<BitcoinNodeHash>, Vec<BitcoinNodeHash>), DomainError> {
        let mut provided: HashMap<OutPoint, UtxoEntry> = spent_utxos
            .iter()
            .map(|s| (s.outpoint.clone(), s.entry.clone()))
            .collect();
        let mut created_in_block: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        let mut created_order: Vec<OutPoint> = Vec::new();
        let mut utreexo_spends: Vec<BitcoinNodeHash> = Vec::new();

        for tx in transactions {
            let txid = tx.txid()?;
            for outpoint in &tx.body.inputs {
                if created_in_block.remove(outpoint).is_none() {
                    let entry = provided
                        .remove(outpoint)
                        .ok_or_else(|| DomainError::UtxoNotFound(outpoint.clone()))?;
                    utreexo_spends.push(hash_utxo(outpoint, &entry));
                }
            }
            for (vout, out) in tx.body.outputs.iter().enumerate() {
                if out.is_pegout() {
                    continue;
                }
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                let entry = UtxoEntry {
                    value: out.value,
                    recipient_pk_hash: out.recipient_pk_hash,
                    height: block_height,
                };
                created_order.push(op.clone());
                created_in_block.insert(op, entry);
            }
        }

        let utreexo_adds: Vec<BitcoinNodeHash> = created_order
            .into_iter()
            .filter_map(|op| created_in_block.remove(&op).map(|e| hash_utxo(&op, &e)))
            .collect();

        Ok((utreexo_adds, utreexo_spends))
    }
}
