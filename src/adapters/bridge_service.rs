use crate::domain::model::{OutPoint, SpentUtxo, Transaction, UtxoEntry, hash_utxo};
use crate::ports::proof_provider::{BridgeProofPlan, ProofService, ProofServiceError};
use rustreexo::mem_forest::MemForest;
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use std::collections::{HashMap, HashSet};
use std::io::Cursor;

/// Utreexo Bridge service backed by `MemForest<BitcoinNodeHash>`, equipped with:
/// 1. An O(1) `known_outpoints` membership index acting as a pre-signature anti-DoS filter.
/// 2. A `batch_proof_cache` avoiding redundant proof recomputations within the same block tip.
///
/// Note: `MemForest` uses `Rc`/`RefCell` (`!Send`) and lives exclusively inside `NodeActor`.
pub struct BridgeService {
    forest: MemForest<BitcoinNodeHash>,
    known_outpoints: HashSet<OutPoint>,
    batch_proof_cache: HashMap<Vec<OutPoint>, Proof<BitcoinNodeHash>>,
}

impl Default for BridgeService {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeService {
    pub fn new() -> Self {
        Self {
            forest: MemForest::new(),
            known_outpoints: HashSet::new(),
            batch_proof_cache: HashMap::new(),
        }
    }

    pub fn from_bytes_and_utxos(
        bytes: &[u8],
        live_outpoints: impl IntoIterator<Item = OutPoint>,
    ) -> Result<Self, ProofServiceError> {
        let forest = if bytes.is_empty() {
            MemForest::new()
        } else {
            MemForest::deserialize(Cursor::new(bytes))?
        };
        Ok(Self {
            forest,
            known_outpoints: live_outpoints.into_iter().collect(),
            batch_proof_cache: HashMap::new(),
        })
    }

    pub fn cache_len(&self) -> usize {
        self.batch_proof_cache.len()
    }
}

impl ProofService for BridgeService {
    #[inline]
    fn contains_utxo_fast(&self, outpoint: &OutPoint) -> bool {
        self.known_outpoints.contains(outpoint)
    }

    fn prove_outpoints(
        &mut self,
        targets: &[(OutPoint, UtxoEntry)],
    ) -> Result<Proof<BitcoinNodeHash>, ProofServiceError> {
        if targets.is_empty() {
            return Ok(Proof::default());
        }
        let cache_key: Vec<OutPoint> = targets.iter().map(|(op, _)| op.clone()).collect();
        if let Some(cached) = self.batch_proof_cache.get(&cache_key) {
            return Ok(cached.clone());
        }

        let hashes: Vec<BitcoinNodeHash> = targets
            .iter()
            .map(|(op, entry)| hash_utxo(op, entry))
            .collect();
        let proof = self
            .forest
            .prove(&hashes)
            .map_err(ProofServiceError::Proving)?;
        self.batch_proof_cache.insert(cache_key, proof.clone());
        Ok(proof)
    }

    fn plan_block_proof<F>(
        &self,
        next_height: u64,
        transactions: &[Transaction],
        lookup_utxo: F,
    ) -> Result<BridgeProofPlan, ProofServiceError>
    where
        F: Fn(&OutPoint) -> Option<UtxoEntry>,
    {
        let mut created_in_block: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        let mut created_order: Vec<OutPoint> = Vec::new();
        let mut spend_hashes: Vec<BitcoinNodeHash> = Vec::new();
        let mut spent_utxos: Vec<SpentUtxo> = Vec::new();

        for tx in transactions {
            let txid = tx
                .txid()
                .map_err(|e| ProofServiceError::Proving(e.to_string()))?;
            for outpoint in &tx.body.inputs {
                if created_in_block.remove(outpoint).is_none() {
                    let entry = lookup_utxo(outpoint)
                        .ok_or_else(|| ProofServiceError::UtxoNotFound(outpoint.clone()))?;
                    spend_hashes.push(hash_utxo(outpoint, &entry));
                    spent_utxos.push(SpentUtxo {
                        outpoint: outpoint.clone(),
                        entry,
                    });
                }
            }
            for (vout, out) in tx.body.outputs.iter().enumerate() {
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                let entry = UtxoEntry {
                    value: out.value,
                    recipient_pk_hash: out.recipient_pk_hash,
                    height: next_height,
                };
                created_order.push(op.clone());
                created_in_block.insert(op, entry);
            }
        }

        let add_hashes: Vec<BitcoinNodeHash> = created_order
            .into_iter()
            .filter_map(|op| created_in_block.remove(&op).map(|e| hash_utxo(&op, &e)))
            .collect();

        let proof = if spend_hashes.is_empty() {
            Proof::default()
        } else {
            self.forest
                .prove(&spend_hashes)
                .map_err(ProofServiceError::Proving)?
        };

        let mut proof_bytes = Vec::new();
        proof
            .serialize(&mut proof_bytes)
            .map_err(|e| ProofServiceError::Proving(e.to_string()))?;

        Ok(BridgeProofPlan {
            proof,
            proof_bytes,
            spent_utxos,
            add_hashes,
            spend_hashes,
        })
    }

    fn replay_leaf_delta(
        &mut self,
        add_hashes: &[BitcoinNodeHash],
        spend_hashes: &[BitcoinNodeHash],
    ) -> Result<(), ProofServiceError> {
        self.forest
            .modify(add_hashes, spend_hashes)
            .map_err(ProofServiceError::Proving)?;
        self.batch_proof_cache.clear();
        Ok(())
    }

    fn apply_delta(
        &mut self,
        added: &[(OutPoint, UtxoEntry)],
        removed: &[OutPoint],
        add_hashes: &[BitcoinNodeHash],
        spend_hashes: &[BitcoinNodeHash],
    ) -> Result<(), ProofServiceError> {
        self.forest
            .modify(add_hashes, spend_hashes)
            .map_err(ProofServiceError::Proving)?;
        for op in removed {
            self.known_outpoints.remove(op);
        }
        for (op, _) in added {
            self.known_outpoints.insert(op.clone());
        }
        self.batch_proof_cache.clear();
        Ok(())
    }

    fn to_bytes(&self) -> Result<Vec<u8>, ProofServiceError> {
        let mut buf = Vec::new();
        self.forest.serialize(&mut buf)?;
        Ok(buf)
    }

    fn roots_match(&self, stump: &Stump) -> bool {
        let forest_roots: Vec<BitcoinNodeHash> = self
            .forest
            .get_roots()
            .iter()
            .map(|n| n.get_data())
            .collect();
        forest_roots == stump.roots
    }
}
