use crate::domain::crypto::{Hash256, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{Block, BlockPackage, CompactBlock, OutPoint, Transaction, UtxoEntry};
use crate::domain::state::StumpValidator;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MempoolError {
    #[error("transaction already in mempool")]
    AlreadyInMempool,
    #[error("mempool is full (limit {max_txs})")]
    Full { max_txs: usize },
    #[error("transaction fee {actual} is below minimum required {min_fee}")]
    FeeTooLow { actual: u64, min_fee: u64 },
    #[error("outpoint {0:?} is already spent by another pending transaction in mempool")]
    OutpointConflict(OutPoint),
    #[error("rejected by O(1) pre-signature Utreexo filter: unknown outpoint {0:?}")]
    FilteredUnknownOutpoint(OutPoint),
    #[error("transaction failed domain validation: {0}")]
    Domain(#[from] DomainError),
    #[error("serialization error: {0}")]
    Serialization(#[from] postcard::Error),
}

#[derive(Clone, Debug)]
pub struct MempoolConfig {
    pub max_txs: usize,
    pub min_fee: u64,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_txs: 4096,
            min_fee: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub txid: Hash256,
    pub wtxid: Hash256,
    pub fee: u64,
    pub size_bytes: usize,
}

impl MempoolEntry {
    /// Fee rate scaled by 1,000 (milli-sats per byte) for deterministic integer sorting.
    pub fn fee_rate_milli(&self) -> u128 {
        let denom = self.size_bytes.max(1) as u128;
        ((self.fee as u128) * 1_000) / denom
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MempoolSummary {
    pub count: usize,
    pub total_fees: u64,
    pub txids: Vec<String>,
}

/// Outcome of attempting to reconstruct a full [`BlockPackage`] from a [`CompactBlock`].
// Short-lived return value; boxing the common `Complete` case would only add an allocation.
#[allow(clippy::large_enum_variant)]
pub enum CompactBlockReconstruction {
    Complete(BlockPackage),
    MissingTxs {
        block_hash: Hash256,
        missing_indices: Vec<u32>,
    },
}

pub struct Mempool {
    config: MempoolConfig,
    txs: HashMap<Hash256, MempoolEntry>,
    spent_outpoints: HashMap<OutPoint, Hash256>,
    relay_fifo: VecDeque<Hash256>,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new(MempoolConfig::default())
    }
}

impl Mempool {
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            config,
            txs: HashMap::new(),
            spent_outpoints: HashMap::new(),
            relay_fifo: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    pub fn get(&self, txid: &Hash256) -> Option<&MempoolEntry> {
        self.txs.get(txid)
    }

    pub fn is_outpoint_spent(&self, outpoint: &OutPoint) -> bool {
        self.spent_outpoints.contains_key(outpoint)
    }

    /// Value paid to `pk_hash` by transactions waiting in the mempool (spendable only once
    /// confirmed: an unconfirmed output has no Utreexo proof yet). Peg-Out burns never count.
    pub fn pending_incoming(&self, pk_hash: &Hash256) -> u64 {
        self.txs
            .values()
            .flat_map(|e| e.tx.body.outputs.iter())
            .filter(|o| o.pegout_l1.is_none() && &o.recipient_pk_hash == pk_hash)
            .fold(0u64, |acc, o| acc.saturating_add(o.value))
    }

    pub fn summary(&self) -> MempoolSummary {
        let mut entries: Vec<&MempoolEntry> = self.txs.values().collect();
        entries.sort_by(|a, b| {
            b.fee_rate_milli()
                .cmp(&a.fee_rate_milli())
                .then_with(|| a.txid.cmp(&b.txid))
        });
        let total_fees = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.fee));
        let txids = entries.iter().map(|e| hex::encode(e.txid)).collect();
        MempoolSummary {
            count: entries.len(),
            total_fees,
            txids,
        }
    }

    /// Inserts a validated transaction.
    ///
    /// Runs the O(1) `fast_utxo_filter` BEFORE spending CPU verifying ML-DSA-65 signatures!
    pub fn insert<F, G>(
        &mut self,
        tx: Transaction,
        expected_chain_id: u32,
        fast_utxo_filter: Option<G>,
        lookup_utxo: F,
    ) -> Result<Hash256, MempoolError>
    where
        F: Fn(&OutPoint) -> Option<UtxoEntry>,
        G: Fn(&OutPoint) -> bool,
    {
        self.insert_at_height(
            tx,
            expected_chain_id,
            u64::MAX,
            fast_utxo_filter,
            lookup_utxo,
        )
    }

    pub fn insert_at_height<F, G>(
        &mut self,
        tx: Transaction,
        expected_chain_id: u32,
        spending_height: u64,
        fast_utxo_filter: Option<G>,
        lookup_utxo: F,
    ) -> Result<Hash256, MempoolError>
    where
        F: Fn(&OutPoint) -> Option<UtxoEntry>,
        G: Fn(&OutPoint) -> bool,
    {
        let txid = tx.txid()?;
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::AlreadyInMempool);
        }
        if self.txs.len() >= self.config.max_txs {
            return Err(MempoolError::Full {
                max_txs: self.config.max_txs,
            });
        }

        // O(1) conflict check + O(1) pre-signature anti-DoS membership filter.
        for op in &tx.body.inputs {
            if self.spent_outpoints.contains_key(op) {
                return Err(MempoolError::OutpointConflict(op.clone()));
            }
            if let Some(ref filter) = fast_utxo_filter
                && !filter(op)
            {
                return Err(MempoolError::FilteredUnknownOutpoint(op.clone()));
            }
        }

        let fee = StumpValidator::validate_standalone_tx_at_height(
            &tx,
            expected_chain_id,
            spending_height,
            lookup_utxo,
        )?;
        if fee < self.config.min_fee {
            return Err(MempoolError::FeeTooLow {
                actual: fee,
                min_fee: self.config.min_fee,
            });
        }

        let wtxid = tx.wtxid()?;
        let size_bytes = postcard::to_allocvec(&tx)?.len();

        for op in &tx.body.inputs {
            self.spent_outpoints.insert(op.clone(), txid);
        }

        self.txs.insert(
            txid,
            MempoolEntry {
                tx,
                txid,
                wtxid,
                fee,
                size_bytes,
            },
        );

        Ok(txid)
    }

    /// Inserts a gossiped transaction into a stateless Validator's mempool purely for
    /// Compact Block Relay reconstruction. When full, evicts the oldest FIFO entry so
    /// fresh transactions arriving right before a CompactBlock stay warm in cache.
    pub fn insert_for_compact_relay(
        &mut self,
        tx: Transaction,
        expected_chain_id: u32,
    ) -> Result<Hash256, MempoolError> {
        if tx.body.chain_id != expected_chain_id {
            return Err(MempoolError::Domain(DomainError::InvalidChainId {
                expected: expected_chain_id,
                actual: tx.body.chain_id,
            }));
        }
        let txid = tx.txid()?;
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::AlreadyInMempool);
        }
        while self.txs.len() >= self.config.max_txs.max(1) {
            if let Some(oldest_id) = self.relay_fifo.pop_front() {
                if self.txs.contains_key(&oldest_id) {
                    self.remove(&oldest_id);
                }
            } else {
                break;
            }
        }
        let wtxid = tx.wtxid()?;
        let size_bytes = postcard::to_allocvec(&tx)?.len();
        for op in &tx.body.inputs {
            self.spent_outpoints.insert(op.clone(), txid);
        }
        self.txs.insert(
            txid,
            MempoolEntry {
                tx,
                txid,
                wtxid,
                fee: 0,
                size_bytes,
            },
        );
        self.relay_fifo.push_back(txid);
        Ok(txid)
    }

    /// Selects up to `max_count` transactions ordered by highest fee rate (tie-broken by txid).
    pub fn select_transactions(&self, max_count: usize) -> (Vec<Transaction>, u64) {
        let mut entries: Vec<&MempoolEntry> = self.txs.values().collect();
        entries.sort_by(|a, b| {
            b.fee_rate_milli()
                .cmp(&a.fee_rate_milli())
                .then_with(|| a.txid.cmp(&b.txid))
        });

        let mut selected = Vec::with_capacity(max_count.min(entries.len()));
        let mut total_fees = 0u64;
        for entry in entries.into_iter().take(max_count) {
            selected.push(entry.tx.clone());
            total_fees = total_fees.saturating_add(entry.fee);
        }
        (selected, total_fees)
    }

    /// Reconstructs a full [`BlockPackage`] from a [`CompactBlock`] using transactions already
    /// cached in this mempool, returning any missing transaction indices for `GetBlockTxs`.
    pub fn reconstruct_compact_block(&self, compact: &CompactBlock) -> CompactBlockReconstruction {
        let header_hash = compact.header.hash();
        let mut by_short_id: HashMap<[u8; 8], &Transaction> =
            HashMap::with_capacity(self.txs.len());
        for entry in self.txs.values() {
            let sid = hash::compact_short_id(&header_hash, &entry.wtxid);
            by_short_id.insert(sid, &entry.tx);
        }

        let mut slots: Vec<Option<Transaction>> = vec![None; compact.short_txids.len()];
        for (idx, tx) in &compact.prefilled_txs {
            if let Some(slot) = slots.get_mut(*idx as usize) {
                *slot = Some(tx.clone());
            }
        }

        let mut missing_indices = Vec::new();
        for (idx, sid) in compact.short_txids.iter().enumerate() {
            if slots[idx].is_some() {
                continue;
            }
            if let Some(&tx) = by_short_id.get(sid) {
                slots[idx] = Some(tx.clone());
            } else {
                missing_indices.push(idx as u32);
            }
        }

        if !missing_indices.is_empty() {
            return CompactBlockReconstruction::MissingTxs {
                block_hash: header_hash,
                missing_indices,
            };
        }

        let transactions: Vec<Transaction> = slots.into_iter().flatten().collect();
        CompactBlockReconstruction::Complete(BlockPackage {
            block: Block {
                header: compact.header.clone(),
                transactions,
                committee_votes: compact.committee_votes.clone(),
                committee_update: compact.committee_update.clone(),
                vault_update: compact.vault_update.clone(),
            },
            spent_utxos: compact.spent_utxos.clone(),
            proof_bytes: compact.proof_bytes.clone(),
        })
    }

    /// Removes transactions confirmed by `block` or invalidated by its spent UTXOs.
    pub fn revalidate_after_block<F>(
        &mut self,
        block: &Block,
        expected_chain_id: u32,
        lookup_utxo: Option<F>,
    ) where
        F: Fn(&OutPoint) -> Option<UtxoEntry>,
    {
        let mut remove_ids: Vec<Hash256> = Vec::new();
        for tx in &block.transactions {
            if let Ok(txid) = tx.txid()
                && self.txs.contains_key(&txid)
            {
                remove_ids.push(txid);
            }
            for op in &tx.body.inputs {
                if let Some(&conflicting) = self.spent_outpoints.get(op) {
                    remove_ids.push(conflicting);
                }
            }
        }
        for txid in remove_ids {
            self.remove(&txid);
        }

        if let Some(lookup) = lookup_utxo {
            let stale: Vec<Hash256> = self
                .txs
                .iter()
                .filter_map(|(&txid, entry)| {
                    if StumpValidator::validate_standalone_tx_at_height(
                        &entry.tx,
                        expected_chain_id,
                        block.header.height + 1,
                        &lookup,
                    )
                    .is_err()
                    {
                        Some(txid)
                    } else {
                        None
                    }
                })
                .collect();
            for txid in stale {
                self.remove(&txid);
            }
        }
    }

    fn remove(&mut self, txid: &Hash256) {
        if let Some(entry) = self.txs.remove(txid) {
            for op in &entry.tx.body.inputs {
                self.spent_outpoints.remove(op);
            }
        }
    }
}
