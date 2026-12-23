use crate::domain::crypto::Hash256;
use crate::domain::l1::{L1AnchorRecord, L2AnchorCommitment, PegOutReceipt};
use crate::domain::model::{BlockPackage, ChainTip, CommitteeEpoch, OutPoint, UndoData, UtxoEntry};
use crate::ports::storage::{
    AtomicBlockCommit, FOREST_CHECKPOINT_INTERVAL, MAX_UNDO_HISTORY, RepositoryError,
    StateRepository,
};
use crate::ports::zk_prover::{
    MAX_ZK_EPOCH_BLOCKS, ZkAccumulatorState, ZkBlockProof, ZkEpochProof,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use rustreexo::stump::Stump;
use serde::Deserialize;
use std::io::Cursor;
use std::path::Path;

const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const UNDO_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("undo");
const FOREST_CHECKPOINTS_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("forest_checkpoints");
const UTXO_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
/// Secondary B-tree index: `pk_hash (32B) || txid (32B) || vout_be (4B)` -> `&[]`
/// Enables O(log N + k) balance and coin-selection queries instead of O(N) full scans.
const ADDRESS_UTXO_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("address_utxos");
/// Persisted Peg-Out burn receipts: `height_be(8B) || l2_txid(32B) || l2_vout_be(4B)` -> `postcard(PegOutReceipt)`.
const PEGOUTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("pegouts");
/// Bitcoin L1 Taproot anchor records keyed by `l2_height`.
const L1_ANCHORS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("l1_anchors");
/// Persisted Plonky3 ZK-STARK proofs keyed by `l2_height`.
const ZK_PROOFS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("zk_proofs");
/// Dual Poseidon2 UTXO Merkle accumulator state (`root` + `next_leaf_index`) keyed by `l2_height`.
const ZK_STATE_ROOTS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("zk_state_roots");
/// Sliding-window zstd-compressed `Poseidon2UtxoTree` checkpoints keyed by `l2_height`.
const ZK_TREE_CHECKPOINTS_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("zk_tree_checkpoints");
/// Multi-block Plonky3 ZK-STARK epoch proofs keyed by `end_height_be(8B) || start_height_be(8B)`.
const ZK_EPOCH_PROOFS_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("zk_epoch_proofs");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Committee epochs (`epoch -> postcard(CommitteeEpoch)`); epoch 0 comes from the genesis.
const COMMITTEES_TABLE: TableDefinition<u32, &[u8]> = TableDefinition::new("committees");
const VAULTS_TABLE: TableDefinition<u32, &[u8]> = TableDefinition::new("vaults");
/// `l1_txid || signer` -> mature anchor of a key that was ever authorized (R6/R7; the index
/// filters by key epoch). L1 facts: never removed by L2 rollbacks.
const ANCHORS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("anchors_v2");
/// `l1_txid` -> mature recovery transaction (R7). L1 facts.
const ANCHOR_RECOVERIES_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("anchor_recoveries");
/// `l1_txid` of anchors quarantined by this node (seen above its tip while live, R7).
const ANCHOR_QUARANTINE_TABLE: TableDefinition<&[u8], ()> =
    TableDefinition::new("anchor_quarantine");

const META_KEY_STUMP: &str = "stump";
const META_KEY_TIP: &str = "tip";
/// Hash of the genesis this database was created with (refuses to open under another one).
const META_KEY_GENESIS_HASH: &str = "genesis_hash";

const ADDR_INDEX_KEY_LEN: usize = 32 + 32 + 4;
const PEGOUT_KEY_LEN: usize = 8 + 32 + 4;
const ZK_EPOCH_KEY_LEN: usize = 8 + 8;

#[inline]
fn make_zk_epoch_key(start_height: u64, end_height: u64) -> [u8; ZK_EPOCH_KEY_LEN] {
    let mut key = [0u8; ZK_EPOCH_KEY_LEN];
    key[0..8].copy_from_slice(&end_height.to_be_bytes());
    key[8..16].copy_from_slice(&start_height.to_be_bytes());
    key
}

#[derive(Deserialize)]
struct LegacyL2AnchorCommitmentV1 {
    chain_id: u32,
    l2_height: u64,
    l2_block_hash: Hash256,
    utreexo_root_hash: Hash256,
    pegout_merkle_root: Hash256,
}

#[derive(Deserialize)]
struct LegacyL1AnchorRecordV1 {
    commitment: LegacyL2AnchorCommitmentV1,
    bitcoin_txid: Hash256,
    bitcoin_txid_display: String,
    taproot_script_pubkey_hex: String,
    broadcast: bool,
}

fn decode_l1_anchor_record(bytes: &[u8]) -> Result<L1AnchorRecord, RepositoryError> {
    if let Ok((rec, rem)) = postcard::take_from_bytes::<L1AnchorRecord>(bytes)
        && rem.is_empty()
    {
        return Ok(rec);
    }
    let (v1, rem) = postcard::take_from_bytes::<LegacyL1AnchorRecordV1>(bytes).map_err(map_ser)?;
    if !rem.is_empty() {
        return Err(RepositoryError::Serialization(
            "trailing bytes in legacy L1AnchorRecord".into(),
        ));
    }
    Ok(L1AnchorRecord {
        commitment: L2AnchorCommitment {
            chain_id: v1.commitment.chain_id,
            l2_height: v1.commitment.l2_height,
            l2_block_hash: v1.commitment.l2_block_hash,
            utreexo_root_hash: v1.commitment.utreexo_root_hash,
            pegout_merkle_root: v1.commitment.pegout_merkle_root,
            zk_anchor: None,
        },
        bitcoin_txid: v1.bitcoin_txid,
        bitcoin_txid_display: v1.bitcoin_txid_display,
        taproot_script_pubkey_hex: v1.taproot_script_pubkey_hex,
        broadcast: v1.broadcast,
    })
}

fn map_redb<E: std::fmt::Display>(err: E) -> RepositoryError {
    RepositoryError::Backend(err.to_string())
}

fn map_ser<E: std::fmt::Display>(err: E) -> RepositoryError {
    RepositoryError::Serialization(err.to_string())
}

#[inline]
fn make_addr_index_key(pk_hash: &Hash256, outpoint: &OutPoint) -> [u8; ADDR_INDEX_KEY_LEN] {
    let mut key = [0u8; ADDR_INDEX_KEY_LEN];
    key[0..32].copy_from_slice(pk_hash);
    key[32..64].copy_from_slice(&outpoint.txid);
    key[64..68].copy_from_slice(&outpoint.vout.to_be_bytes());
    key
}

#[inline]
fn parse_outpoint_from_addr_key(key: &[u8]) -> Option<OutPoint> {
    if key.len() != ADDR_INDEX_KEY_LEN {
        return None;
    }
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&key[32..64]);
    let vout = u32::from_be_bytes([key[64], key[65], key[66], key[67]]);
    Some(OutPoint { txid, vout })
}

#[inline]
fn make_pegout_key(height: u64, l2_txid: &Hash256, l2_vout: u32) -> [u8; PEGOUT_KEY_LEN] {
    let mut key = [0u8; PEGOUT_KEY_LEN];
    key[0..8].copy_from_slice(&height.to_be_bytes());
    key[8..40].copy_from_slice(l2_txid);
    key[40..44].copy_from_slice(&l2_vout.to_be_bytes());
    key
}

/// ACID Copy-on-Write persistence adapter backed by `redb`.
pub struct RedbStore {
    db: Database,
}

impl RedbStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, RepositoryError> {
        let db = Database::create(path).map_err(map_redb)?;
        let write_txn = db.begin_write().map_err(map_redb)?;
        {
            write_txn.open_table(BLOCKS_TABLE).map_err(map_redb)?;
            write_txn.open_table(UNDO_TABLE).map_err(map_redb)?;
            write_txn
                .open_table(FOREST_CHECKPOINTS_TABLE)
                .map_err(map_redb)?;
            write_txn.open_table(UTXO_TABLE).map_err(map_redb)?;
            write_txn.open_table(ADDRESS_UTXO_TABLE).map_err(map_redb)?;
            write_txn.open_table(PEGOUTS_TABLE).map_err(map_redb)?;
            write_txn.open_table(L1_ANCHORS_TABLE).map_err(map_redb)?;
            write_txn.open_table(ZK_PROOFS_TABLE).map_err(map_redb)?;
            write_txn
                .open_table(ZK_STATE_ROOTS_TABLE)
                .map_err(map_redb)?;
            write_txn
                .open_table(ZK_TREE_CHECKPOINTS_TABLE)
                .map_err(map_redb)?;
            write_txn
                .open_table(ZK_EPOCH_PROOFS_TABLE)
                .map_err(map_redb)?;
            write_txn.open_table(META_TABLE).map_err(map_redb)?;
            write_txn.open_table(COMMITTEES_TABLE).map_err(map_redb)?;
            write_txn.open_table(VAULTS_TABLE).map_err(map_redb)?;
            write_txn.open_table(ANCHORS_TABLE).map_err(map_redb)?;
            write_txn
                .open_table(ANCHOR_RECOVERIES_TABLE)
                .map_err(map_redb)?;
            write_txn
                .open_table(ANCHOR_QUARANTINE_TABLE)
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(Self { db })
    }

    pub fn undo_count(&self) -> Result<u64, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(UNDO_TABLE).map_err(map_redb)?;
        table.len().map_err(map_redb)
    }

    pub fn checkpoint_count(&self) -> Result<u64, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(FOREST_CHECKPOINTS_TABLE)
            .map_err(map_redb)?;
        table.len().map_err(map_redb)
    }
}

impl StateRepository for RedbStore {
    fn commit_block_atomic(&self, commit: &AtomicBlockCommit<'_>) -> Result<(), RepositoryError> {
        let mut stump_bytes = Vec::new();
        commit
            .stump
            .serialize(&mut stump_bytes)
            .map_err(|e| RepositoryError::Stump(format!("{e:?}")))?;

        let tip_bytes = postcard::to_allocvec(commit.tip).map_err(map_ser)?;
        let pkg_bytes = postcard::to_allocvec(commit.package).map_err(map_ser)?;
        let undo_bytes = postcard::to_allocvec(commit.undo_data).map_err(map_ser)?;
        let epoch_item = match commit.new_committee_epoch {
            Some(e) => Some((e.epoch, postcard::to_allocvec(e).map_err(map_ser)?)),
            None => None,
        };
        let vault_item = match commit.new_vault_epoch {
            Some(e) => Some((e.seq, postcard::to_allocvec(e).map_err(map_ser)?)),
            None => None,
        };

        let mut pegout_items: Vec<([u8; PEGOUT_KEY_LEN], Vec<u8>)> =
            Vec::with_capacity(commit.pegout_receipts.len());
        for receipt in commit.pegout_receipts {
            pegout_items.push((
                make_pegout_key(commit.height, &receipt.l2_txid, receipt.l2_vout),
                postcard::to_allocvec(receipt).map_err(map_ser)?,
            ));
        }

        let mut removed_items: Vec<(OutPoint, Vec<u8>)> = Vec::new();
        let mut added_items: Vec<(Vec<u8>, Vec<u8>, [u8; ADDR_INDEX_KEY_LEN])> = Vec::new();
        if commit.persist_utxo_index {
            removed_items.reserve(commit.removed_utxos.len());
            for op in commit.removed_utxos {
                removed_items.push((op.clone(), postcard::to_allocvec(op).map_err(map_ser)?));
            }
            added_items.reserve(commit.added_utxos.len());
            for (op, entry) in commit.added_utxos {
                added_items.push((
                    postcard::to_allocvec(op).map_err(map_ser)?,
                    postcard::to_allocvec(entry).map_err(map_ser)?,
                    make_addr_index_key(&entry.recipient_pk_hash, op),
                ));
            }
        }

        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            if let Some((epoch, bytes)) = &epoch_item {
                let mut committees = write_txn.open_table(COMMITTEES_TABLE).map_err(map_redb)?;
                committees
                    .insert(*epoch, bytes.as_slice())
                    .map_err(map_redb)?;
            }
            if let Some((seq, bytes)) = &vault_item {
                let mut vaults = write_txn.open_table(VAULTS_TABLE).map_err(map_redb)?;
                vaults.insert(*seq, bytes.as_slice()).map_err(map_redb)?;
            }
            let mut blocks_table = write_txn.open_table(BLOCKS_TABLE).map_err(map_redb)?;
            blocks_table
                .insert(commit.height, pkg_bytes.as_slice())
                .map_err(map_redb)?;

            let mut undo_table = write_txn.open_table(UNDO_TABLE).map_err(map_redb)?;
            undo_table
                .insert(commit.height, undo_bytes.as_slice())
                .map_err(map_redb)?;
            // Sliding reorg window pruning: bound UNDO_TABLE to at most MAX_UNDO_HISTORY entries.
            if commit.height > MAX_UNDO_HISTORY {
                let expired = commit.height - MAX_UNDO_HISTORY;
                undo_table.remove(expired).map_err(map_redb)?;
            }

            if commit.persist_utxo_index {
                let mut utxo_table = write_txn.open_table(UTXO_TABLE).map_err(map_redb)?;
                let mut addr_table = write_txn.open_table(ADDRESS_UTXO_TABLE).map_err(map_redb)?;

                for (op, key) in &removed_items {
                    let prev_pk_hash = {
                        let maybe_guard = utxo_table.get(key.as_slice()).map_err(map_redb)?;
                        if let Some(guard) = maybe_guard {
                            let existing: UtxoEntry =
                                postcard::from_bytes(guard.value()).map_err(map_ser)?;
                            Some(existing.recipient_pk_hash)
                        } else {
                            None
                        }
                    };
                    if let Some(pk_hash) = prev_pk_hash {
                        let addr_key = make_addr_index_key(&pk_hash, op);
                        addr_table.remove(addr_key.as_slice()).map_err(map_redb)?;
                    }
                    utxo_table.remove(key.as_slice()).map_err(map_redb)?;
                }

                for (key, val, addr_key) in &added_items {
                    utxo_table
                        .insert(key.as_slice(), val.as_slice())
                        .map_err(map_redb)?;
                    addr_table
                        .insert(addr_key.as_slice(), &[][..])
                        .map_err(map_redb)?;
                }
            }

            if let Some(cp_bytes) = commit.forest_checkpoint_bytes {
                let mut cp_table = write_txn
                    .open_table(FOREST_CHECKPOINTS_TABLE)
                    .map_err(map_redb)?;
                cp_table.insert(commit.height, cp_bytes).map_err(map_redb)?;
                // Prune checkpoints older than the reorg window + one checkpoint interval
                // so rollback within MAX_UNDO_HISTORY always has an anchor checkpoint <= target.
                let retain_floor = commit
                    .height
                    .saturating_sub(MAX_UNDO_HISTORY + FOREST_CHECKPOINT_INTERVAL);
                if retain_floor > 0 {
                    let old_keys: Vec<u64> = cp_table
                        .range(0..retain_floor)
                        .map_err(map_redb)?
                        .filter_map(|res| res.ok().map(|(k, _)| k.value()))
                        .collect();
                    for old_h in old_keys {
                        cp_table.remove(old_h).map_err(map_redb)?;
                    }
                }
            }

            let mut meta_table = write_txn.open_table(META_TABLE).map_err(map_redb)?;
            meta_table
                .insert(META_KEY_STUMP, stump_bytes.as_slice())
                .map_err(map_redb)?;
            meta_table
                .insert(META_KEY_TIP, tip_bytes.as_slice())
                .map_err(map_redb)?;

            if !pegout_items.is_empty() {
                let mut pegouts_table = write_txn.open_table(PEGOUTS_TABLE).map_err(map_redb)?;
                for (key, val) in &pegout_items {
                    pegouts_table
                        .insert(key.as_slice(), val.as_slice())
                        .map_err(map_redb)?;
                }
            }
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn rollback_tip_atomic(
        &self,
        restore_utxo_index: bool,
    ) -> Result<(ChainTip, Stump, UndoData), RepositoryError> {
        let current_tip = self.load_tip()?;
        if current_tip.height == 0 {
            return Err(RepositoryError::CannotRollbackGenesis);
        }
        let undo = self
            .get_undo_data(current_tip.height)?
            .ok_or(RepositoryError::UndoNotFound(current_tip.height))?;

        let prev_stump = Stump::deserialize(Cursor::new(&undo.prev_stump_bytes))
            .map_err(|e| RepositoryError::Stump(format!("{e:?}")))?;
        let prev_tip_bytes = postcard::to_allocvec(&undo.prev_tip).map_err(map_ser)?;
        // An epoch scheduled by the rolled-back block goes with it.
        let rolled_back = self.get_block_package(current_tip.height)?;
        let scheduled_epoch = rolled_back
            .as_ref()
            .and_then(|pkg| pkg.block.committee_update.as_ref().map(|u| u.new_epoch));
        // Likewise the vault epoch it created.
        let created_vault = if rolled_back
            .as_ref()
            .is_some_and(|pkg| pkg.block.vault_update.is_some())
        {
            self.load_vault_epochs()?
                .into_iter()
                .find(|e| e.seq > 0 && e.inclusion_height == current_tip.height)
                .map(|e| e.seq)
        } else {
            None
        };

        let mut del_items: Vec<(OutPoint, Vec<u8>)> = Vec::new();
        let mut restore_items: Vec<(Vec<u8>, Vec<u8>, [u8; ADDR_INDEX_KEY_LEN])> = Vec::new();
        if restore_utxo_index {
            for op in &undo.created_outpoints {
                del_items.push((op.clone(), postcard::to_allocvec(op).map_err(map_ser)?));
            }
            for su in &undo.spent_utxos {
                restore_items.push((
                    postcard::to_allocvec(&su.outpoint).map_err(map_ser)?,
                    postcard::to_allocvec(&su.entry).map_err(map_ser)?,
                    make_addr_index_key(&su.entry.recipient_pk_hash, &su.outpoint),
                ));
            }
        }

        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut blocks_table = write_txn.open_table(BLOCKS_TABLE).map_err(map_redb)?;
            blocks_table.remove(current_tip.height).map_err(map_redb)?;

            if let Some(epoch) = scheduled_epoch {
                let mut committees = write_txn.open_table(COMMITTEES_TABLE).map_err(map_redb)?;
                committees.remove(epoch).map_err(map_redb)?;
            }
            if let Some(seq) = created_vault {
                let mut vaults = write_txn.open_table(VAULTS_TABLE).map_err(map_redb)?;
                vaults.remove(seq).map_err(map_redb)?;
            }

            let mut undo_table = write_txn.open_table(UNDO_TABLE).map_err(map_redb)?;
            undo_table.remove(current_tip.height).map_err(map_redb)?;

            let mut cp_table = write_txn
                .open_table(FOREST_CHECKPOINTS_TABLE)
                .map_err(map_redb)?;
            cp_table.remove(current_tip.height).map_err(map_redb)?;

            {
                let mut pegouts_table = write_txn.open_table(PEGOUTS_TABLE).map_err(map_redb)?;
                let mut start_key = [0u8; PEGOUT_KEY_LEN];
                start_key[0..8].copy_from_slice(&current_tip.height.to_be_bytes());
                let mut end_key = [0xFFu8; PEGOUT_KEY_LEN];
                end_key[0..8].copy_from_slice(&current_tip.height.to_be_bytes());
                let doomed_keys: Vec<Vec<u8>> = pegouts_table
                    .range(start_key.as_slice()..=end_key.as_slice())
                    .map_err(map_redb)?
                    .filter_map(|res| res.ok().map(|(k, _)| k.value().to_vec()))
                    .collect();
                for k in doomed_keys {
                    pegouts_table.remove(k.as_slice()).map_err(map_redb)?;
                }
            }

            {
                let mut anchors_table = write_txn.open_table(L1_ANCHORS_TABLE).map_err(map_redb)?;
                anchors_table.remove(current_tip.height).map_err(map_redb)?;
            }

            {
                let mut zk_table = write_txn.open_table(ZK_PROOFS_TABLE).map_err(map_redb)?;
                zk_table.remove(current_tip.height).map_err(map_redb)?;
            }

            {
                let mut zk_roots = write_txn
                    .open_table(ZK_STATE_ROOTS_TABLE)
                    .map_err(map_redb)?;
                zk_roots.remove(current_tip.height).map_err(map_redb)?;
            }

            {
                let mut zk_cps = write_txn
                    .open_table(ZK_TREE_CHECKPOINTS_TABLE)
                    .map_err(map_redb)?;
                zk_cps.remove(current_tip.height).map_err(map_redb)?;
            }

            {
                let mut zk_epochs = write_txn
                    .open_table(ZK_EPOCH_PROOFS_TABLE)
                    .map_err(map_redb)?;
                let mut start_key = [0u8; ZK_EPOCH_KEY_LEN];
                start_key[0..8].copy_from_slice(&current_tip.height.to_be_bytes());
                let end_key = [0xFFu8; ZK_EPOCH_KEY_LEN];
                let doomed: Vec<Vec<u8>> = zk_epochs
                    .range(start_key.as_slice()..=end_key.as_slice())
                    .map_err(map_redb)?
                    .filter_map(|res| res.ok().map(|(k, _)| k.value().to_vec()))
                    .collect();
                for k in doomed {
                    zk_epochs.remove(k.as_slice()).map_err(map_redb)?;
                }
            }

            if restore_utxo_index {
                let mut utxo_table = write_txn.open_table(UTXO_TABLE).map_err(map_redb)?;
                let mut addr_table = write_txn.open_table(ADDRESS_UTXO_TABLE).map_err(map_redb)?;

                for (op, k) in &del_items {
                    let prev_pk_hash = {
                        let maybe_guard = utxo_table.get(k.as_slice()).map_err(map_redb)?;
                        if let Some(guard) = maybe_guard {
                            let existing: UtxoEntry =
                                postcard::from_bytes(guard.value()).map_err(map_ser)?;
                            Some(existing.recipient_pk_hash)
                        } else {
                            None
                        }
                    };
                    if let Some(pk_hash) = prev_pk_hash {
                        let addr_key = make_addr_index_key(&pk_hash, op);
                        addr_table.remove(addr_key.as_slice()).map_err(map_redb)?;
                    }
                    utxo_table.remove(k.as_slice()).map_err(map_redb)?;
                }

                for (k, v, addr_key) in &restore_items {
                    utxo_table
                        .insert(k.as_slice(), v.as_slice())
                        .map_err(map_redb)?;
                    addr_table
                        .insert(addr_key.as_slice(), &[][..])
                        .map_err(map_redb)?;
                }
            }

            let mut meta_table = write_txn.open_table(META_TABLE).map_err(map_redb)?;
            meta_table
                .insert(META_KEY_TIP, prev_tip_bytes.as_slice())
                .map_err(map_redb)?;
            meta_table
                .insert(META_KEY_STUMP, undo.prev_stump_bytes.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;

        Ok((undo.prev_tip.clone(), prev_stump, undo))
    }

    fn load_tip(&self) -> Result<ChainTip, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(META_TABLE).map_err(map_redb)?;
        if let Some(guard) = table.get(META_KEY_TIP).map_err(map_redb)? {
            postcard::from_bytes(guard.value()).map_err(map_ser)
        } else {
            Ok(ChainTip::default())
        }
    }

    fn load_stump(&self) -> Result<Stump, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(META_TABLE).map_err(map_redb)?;
        if let Some(guard) = table.get(META_KEY_STUMP).map_err(map_redb)? {
            Stump::deserialize(Cursor::new(guard.value()))
                .map_err(|e| RepositoryError::Stump(format!("{e:?}")))
        } else {
            Ok(Stump::new())
        }
    }

    fn load_committee_epochs(&self) -> Result<Vec<CommitteeEpoch>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(COMMITTEES_TABLE).map_err(map_redb)?;
        let mut epochs = Vec::new();
        for entry in table.iter().map_err(map_redb)? {
            let (_, value) = entry.map_err(map_redb)?;
            epochs.push(postcard::from_bytes(value.value()).map_err(map_ser)?);
        }
        Ok(epochs)
    }

    fn save_committee_epoch(&self, epoch: &CommitteeEpoch) -> Result<(), RepositoryError> {
        let bytes = postcard::to_allocvec(epoch).map_err(map_ser)?;
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn.open_table(COMMITTEES_TABLE).map_err(map_redb)?;
            table
                .insert(epoch.epoch, bytes.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn load_vault_epochs(&self) -> Result<Vec<crate::domain::vault::VaultEpoch>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(VAULTS_TABLE).map_err(map_redb)?;
        let mut epochs = Vec::new();
        for entry in table.iter().map_err(map_redb)? {
            let (_, value) = entry.map_err(map_redb)?;
            epochs.push(postcard::from_bytes(value.value()).map_err(map_ser)?);
        }
        Ok(epochs)
    }

    fn save_vault_epoch(
        &self,
        epoch: &crate::domain::vault::VaultEpoch,
    ) -> Result<(), RepositoryError> {
        let bytes = postcard::to_allocvec(epoch).map_err(map_ser)?;
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn.open_table(VAULTS_TABLE).map_err(map_redb)?;
            table
                .insert(epoch.seq, bytes.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn load_anchors(&self) -> Result<Vec<crate::domain::anchor::AnchorRecord>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(ANCHORS_TABLE).map_err(map_redb)?;
        let mut anchors = Vec::new();
        for entry in table.iter().map_err(map_redb)? {
            let (_, value) = entry.map_err(map_redb)?;
            anchors.push(postcard::from_bytes(value.value()).map_err(map_ser)?);
        }
        Ok(anchors)
    }

    fn save_anchor(
        &self,
        anchor: &crate::domain::anchor::AnchorRecord,
    ) -> Result<(), RepositoryError> {
        let bytes = postcard::to_allocvec(anchor).map_err(map_ser)?;
        let mut key = [0u8; 64];
        key[..32].copy_from_slice(&anchor.l1_txid);
        key[32..].copy_from_slice(&anchor.signer);
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn.open_table(ANCHORS_TABLE).map_err(map_redb)?;
            table
                .insert(key.as_slice(), bytes.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn load_anchor_recoveries(
        &self,
    ) -> Result<Vec<crate::domain::anchor_recovery::RecoveryRecord>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ANCHOR_RECOVERIES_TABLE)
            .map_err(map_redb)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(map_redb)? {
            let (_, value) = entry.map_err(map_redb)?;
            out.push(postcard::from_bytes(value.value()).map_err(map_ser)?);
        }
        Ok(out)
    }

    fn save_anchor_recovery(
        &self,
        record: &crate::domain::anchor_recovery::RecoveryRecord,
    ) -> Result<(), RepositoryError> {
        let bytes = postcard::to_allocvec(record).map_err(map_ser)?;
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn
                .open_table(ANCHOR_RECOVERIES_TABLE)
                .map_err(map_redb)?;
            table
                .insert(record.l1_txid.as_slice(), bytes.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn load_anchor_quarantine(&self) -> Result<Vec<Hash256>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ANCHOR_QUARANTINE_TABLE)
            .map_err(map_redb)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(map_redb)? {
            let (key, _) = entry.map_err(map_redb)?;
            if let Ok(txid) = <Hash256>::try_from(key.value()) {
                out.push(txid);
            }
        }
        Ok(out)
    }

    fn save_anchor_quarantine(&self, l1_txid: &Hash256) -> Result<(), RepositoryError> {
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn
                .open_table(ANCHOR_QUARANTINE_TABLE)
                .map_err(map_redb)?;
            table.insert(l1_txid.as_slice(), ()).map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn committee_epoch_at(&self, height: u64) -> Result<Option<CommitteeEpoch>, RepositoryError> {
        Ok(self
            .load_committee_epochs()?
            .into_iter()
            .filter(|e| e.activation_height <= height)
            .max_by_key(|e| e.activation_height))
    }

    fn load_genesis_hash(&self) -> Result<Option<Hash256>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(META_TABLE).map_err(map_redb)?;
        match table.get(META_KEY_GENESIS_HASH).map_err(map_redb)? {
            Some(guard) => {
                let h: Hash256 = guard.value().try_into().map_err(|_| {
                    RepositoryError::Serialization("stored genesis hash is not 32 bytes".into())
                })?;
                Ok(Some(h))
            }
            None => Ok(None),
        }
    }

    fn save_genesis_hash(&self, genesis_hash: &Hash256) -> Result<(), RepositoryError> {
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn.open_table(META_TABLE).map_err(map_redb)?;
            table
                .insert(META_KEY_GENESIS_HASH, genesis_hash.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn get_block_package(&self, height: u64) -> Result<Option<BlockPackage>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(BLOCKS_TABLE).map_err(map_redb)?;
        if let Some(guard) = table.get(height).map_err(map_redb)? {
            let pkg: BlockPackage = postcard::from_bytes(guard.value()).map_err(map_ser)?;
            Ok(Some(pkg))
        } else {
            Ok(None)
        }
    }

    fn get_undo_data(&self, height: u64) -> Result<Option<UndoData>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(UNDO_TABLE).map_err(map_redb)?;
        if let Some(guard) = table.get(height).map_err(map_redb)? {
            let undo: UndoData = postcard::from_bytes(guard.value()).map_err(map_ser)?;
            Ok(Some(undo))
        } else {
            Ok(None)
        }
    }

    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, RepositoryError> {
        let key_bytes = postcard::to_allocvec(outpoint).map_err(map_ser)?;
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(UTXO_TABLE).map_err(map_redb)?;
        if let Some(guard) = table.get(key_bytes.as_slice()).map_err(map_redb)? {
            let entry: UtxoEntry = postcard::from_bytes(guard.value()).map_err(map_ser)?;
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    fn utxo_count(&self) -> Result<u64, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(UTXO_TABLE).map_err(map_redb)?;
        table.len().map_err(map_redb)
    }

    fn all_utxos(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(UTXO_TABLE).map_err(map_redb)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(map_redb)? {
            let (k, v) = item.map_err(map_redb)?;
            let op: OutPoint = postcard::from_bytes(k.value()).map_err(map_ser)?;
            let entry: UtxoEntry = postcard::from_bytes(v.value()).map_err(map_ser)?;
            out.push((op, entry));
        }
        Ok(out)
    }

    /// O(log N + k) B-tree prefix range scan over `ADDRESS_UTXO_TABLE`.
    fn get_utxos_by_pk_hash(
        &self,
        pk_hash: &Hash256,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>, RepositoryError> {
        let mut start_key = [0u8; ADDR_INDEX_KEY_LEN];
        start_key[0..32].copy_from_slice(pk_hash);

        let mut end_key = [0xFFu8; ADDR_INDEX_KEY_LEN];
        end_key[0..32].copy_from_slice(pk_hash);

        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let addr_table = read_txn.open_table(ADDRESS_UTXO_TABLE).map_err(map_redb)?;
        let utxo_table = read_txn.open_table(UTXO_TABLE).map_err(map_redb)?;

        let mut owned = Vec::new();
        for item in addr_table
            .range(start_key.as_slice()..=end_key.as_slice())
            .map_err(map_redb)?
        {
            let (k, _) = item.map_err(map_redb)?;
            if let Some(op) = parse_outpoint_from_addr_key(k.value()) {
                let utxo_key = postcard::to_allocvec(&op).map_err(map_ser)?;
                if let Some(guard) = utxo_table.get(utxo_key.as_slice()).map_err(map_redb)? {
                    let entry: UtxoEntry = postcard::from_bytes(guard.value()).map_err(map_ser)?;
                    owned.push((op, entry));
                }
            }
        }
        Ok(owned)
    }

    fn save_forest_checkpoint(
        &self,
        height: u64,
        forest_bytes: &[u8],
    ) -> Result<(), RepositoryError> {
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut cp_table = write_txn
                .open_table(FOREST_CHECKPOINTS_TABLE)
                .map_err(map_redb)?;
            cp_table.insert(height, forest_bytes).map_err(map_redb)?;

            let retain_floor = height.saturating_sub(MAX_UNDO_HISTORY + FOREST_CHECKPOINT_INTERVAL);
            if retain_floor > 0 {
                let old_keys: Vec<u64> = cp_table
                    .range(0..retain_floor)
                    .map_err(map_redb)?
                    .filter_map(|res| res.ok().map(|(k, _)| k.value()))
                    .collect();
                for old_h in old_keys {
                    cp_table.remove(old_h).map_err(map_redb)?;
                }
            }
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn load_latest_forest_checkpoint_at_or_below(
        &self,
        target_height: u64,
    ) -> Result<Option<(u64, Vec<u8>)>, RepositoryError> {
        if target_height == 0 {
            return Ok(None);
        }
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let cp_table = read_txn
            .open_table(FOREST_CHECKPOINTS_TABLE)
            .map_err(map_redb)?;
        let mut range = cp_table.range(1..=target_height).map_err(map_redb)?;
        if let Some(item) = range.next_back() {
            let (k, v) = item.map_err(map_redb)?;
            Ok(Some((k.value(), v.value().to_vec())))
        } else {
            Ok(None)
        }
    }

    fn list_pegouts(&self, from_height: u64) -> Result<Vec<PegOutReceipt>, RepositoryError> {
        let mut start_key = [0u8; PEGOUT_KEY_LEN];
        start_key[0..8].copy_from_slice(&from_height.to_be_bytes());
        let end_key = [0xFFu8; PEGOUT_KEY_LEN];

        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(PEGOUTS_TABLE).map_err(map_redb)?;
        let mut out = Vec::new();
        for item in table
            .range(start_key.as_slice()..=end_key.as_slice())
            .map_err(map_redb)?
        {
            let (_, v) = item.map_err(map_redb)?;
            let receipt: PegOutReceipt = postcard::from_bytes(v.value()).map_err(map_ser)?;
            out.push(receipt);
        }
        Ok(out)
    }

    fn find_pegout(
        &self,
        l2_txid: &Hash256,
        l2_vout: u32,
    ) -> Result<Option<PegOutReceipt>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(PEGOUTS_TABLE).map_err(map_redb)?;
        let vout_be = l2_vout.to_be_bytes();
        for item in table.iter().map_err(map_redb)? {
            let (k, v) = item.map_err(map_redb)?;
            let kb = k.value();
            if kb.len() == PEGOUT_KEY_LEN && &kb[8..40] == l2_txid && kb[40..44] == vout_be {
                let receipt: PegOutReceipt = postcard::from_bytes(v.value()).map_err(map_ser)?;
                return Ok(Some(receipt));
            }
        }
        Ok(None)
    }

    fn save_l1_anchor(&self, record: &L1AnchorRecord) -> Result<(), RepositoryError> {
        let bytes = postcard::to_allocvec(record).map_err(map_ser)?;
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn.open_table(L1_ANCHORS_TABLE).map_err(map_redb)?;
            table
                .insert(record.commitment.l2_height, bytes.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn list_l1_anchors(&self) -> Result<Vec<L1AnchorRecord>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(L1_ANCHORS_TABLE).map_err(map_redb)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(map_redb)? {
            let (_, v) = item.map_err(map_redb)?;
            let rec = decode_l1_anchor_record(v.value())?;
            out.push(rec);
        }
        Ok(out)
    }

    fn latest_l1_anchor(&self) -> Result<Option<L1AnchorRecord>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(L1_ANCHORS_TABLE).map_err(map_redb)?;
        if let Some(item) = table.iter().map_err(map_redb)?.next_back() {
            let (_, v) = item.map_err(map_redb)?;
            let rec = decode_l1_anchor_record(v.value())?;
            Ok(Some(rec))
        } else {
            Ok(None)
        }
    }

    fn save_zk_proof(&self, height: u64, proof: &ZkBlockProof) -> Result<(), RepositoryError> {
        let bytes = postcard::to_allocvec(proof).map_err(map_ser)?;
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn.open_table(ZK_PROOFS_TABLE).map_err(map_redb)?;
            table.insert(height, bytes.as_slice()).map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn get_zk_proof(&self, height: u64) -> Result<Option<ZkBlockProof>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn.open_table(ZK_PROOFS_TABLE).map_err(map_redb)?;
        match table.get(height).map_err(map_redb)? {
            Some(guard) => {
                let proof: ZkBlockProof = postcard::from_bytes(guard.value()).map_err(map_ser)?;
                Ok(Some(proof))
            }
            None => Ok(None),
        }
    }

    fn save_zk_state_root(
        &self,
        height: u64,
        state: &ZkAccumulatorState,
    ) -> Result<(), RepositoryError> {
        let bytes = postcard::to_allocvec(state).map_err(map_ser)?;
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn
                .open_table(ZK_STATE_ROOTS_TABLE)
                .map_err(map_redb)?;
            table.insert(height, bytes.as_slice()).map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn get_zk_state_root(
        &self,
        height: u64,
    ) -> Result<Option<ZkAccumulatorState>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ZK_STATE_ROOTS_TABLE)
            .map_err(map_redb)?;
        match table.get(height).map_err(map_redb)? {
            Some(guard) => {
                let st: ZkAccumulatorState =
                    postcard::from_bytes(guard.value()).map_err(map_ser)?;
                Ok(Some(st))
            }
            None => Ok(None),
        }
    }

    fn save_zk_tree_checkpoint(&self, height: u64, bytes: &[u8]) -> Result<(), RepositoryError> {
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn
                .open_table(ZK_TREE_CHECKPOINTS_TABLE)
                .map_err(map_redb)?;
            table.insert(height, bytes).map_err(map_redb)?;

            let retain_floor =
                height.saturating_sub(MAX_UNDO_HISTORY + 2 * (MAX_ZK_EPOCH_BLOCKS as u64));
            if retain_floor > 0 {
                let old_keys: Vec<u64> = table
                    .range(0..retain_floor)
                    .map_err(map_redb)?
                    .filter_map(|res| res.ok().map(|(k, _)| k.value()))
                    .collect();
                for old_h in old_keys {
                    table.remove(old_h).map_err(map_redb)?;
                }
            }
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn load_latest_zk_tree_checkpoint_at_or_below(
        &self,
        target_height: u64,
    ) -> Result<Option<(u64, Vec<u8>)>, RepositoryError> {
        if target_height == 0 {
            return Ok(None);
        }
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ZK_TREE_CHECKPOINTS_TABLE)
            .map_err(map_redb)?;
        let mut range = table.range(1..=target_height).map_err(map_redb)?;
        if let Some(item) = range.next_back() {
            let (k, v) = item.map_err(map_redb)?;
            Ok(Some((k.value(), v.value().to_vec())))
        } else {
            Ok(None)
        }
    }

    fn save_zk_epoch_proof(&self, proof: &ZkEpochProof) -> Result<(), RepositoryError> {
        let key = make_zk_epoch_key(
            proof.public_inputs.start_height,
            proof.public_inputs.end_height,
        );
        let bytes = postcard::to_allocvec(proof).map_err(map_ser)?;
        let write_txn = self.db.begin_write().map_err(map_redb)?;
        {
            let mut table = write_txn
                .open_table(ZK_EPOCH_PROOFS_TABLE)
                .map_err(map_redb)?;
            table
                .insert(key.as_slice(), bytes.as_slice())
                .map_err(map_redb)?;
        }
        write_txn.commit().map_err(map_redb)?;
        Ok(())
    }

    fn get_zk_epoch_proof(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> Result<Option<ZkEpochProof>, RepositoryError> {
        let key = make_zk_epoch_key(start_height, end_height);
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ZK_EPOCH_PROOFS_TABLE)
            .map_err(map_redb)?;
        match table.get(key.as_slice()).map_err(map_redb)? {
            Some(guard) => {
                let proof: ZkEpochProof = postcard::from_bytes(guard.value()).map_err(map_ser)?;
                Ok(Some(proof))
            }
            None => Ok(None),
        }
    }

    fn find_zk_epoch_proof_ending_at(
        &self,
        target_height: u64,
    ) -> Result<Option<ZkEpochProof>, RepositoryError> {
        let start_key = make_zk_epoch_key(0, target_height);
        let end_key = make_zk_epoch_key(u64::MAX, target_height);
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ZK_EPOCH_PROOFS_TABLE)
            .map_err(map_redb)?;
        let mut range = table
            .range(start_key.as_slice()..=end_key.as_slice())
            .map_err(map_redb)?;
        if let Some(item) = range.next_back() {
            let (_, v) = item.map_err(map_redb)?;
            let proof: ZkEpochProof = postcard::from_bytes(v.value()).map_err(map_ser)?;
            Ok(Some(proof))
        } else {
            Ok(None)
        }
    }

    fn zk_epoch_proofs_ending_in(
        &self,
        after: u64,
        up_to: u64,
    ) -> Result<Vec<ZkEpochProof>, RepositoryError> {
        if up_to <= after {
            return Ok(Vec::new());
        }
        let start_key = make_zk_epoch_key(0, after + 1);
        let end_key = make_zk_epoch_key(u64::MAX, up_to);
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ZK_EPOCH_PROOFS_TABLE)
            .map_err(map_redb)?;
        let mut out = Vec::new();
        for item in table
            .range(start_key.as_slice()..=end_key.as_slice())
            .map_err(map_redb)?
        {
            let (_, v) = item.map_err(map_redb)?;
            out.push(postcard::from_bytes(v.value()).map_err(map_ser)?);
        }
        Ok(out)
    }

    fn latest_zk_state_root_at_or_below(
        &self,
        height: u64,
    ) -> Result<Option<u64>, RepositoryError> {
        let read_txn = self.db.begin_read().map_err(map_redb)?;
        let table = read_txn
            .open_table(ZK_STATE_ROOTS_TABLE)
            .map_err(map_redb)?;
        match table.range(..=height).map_err(map_redb)?.next_back() {
            Some(item) => Ok(Some(item.map_err(map_redb)?.0.value())),
            None => Ok(None),
        }
    }
}
