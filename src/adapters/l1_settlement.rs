use crate::adapters::bitcoin_taproot::{
    ANCHOR_DUST_SATS, BitcoinNetwork, L1FundingUtxo, L1OutputMode, TaprootKeypair,
    build_and_sign_p2mr_anchor_tx, build_and_sign_taproot_anchor_tx, parse_anchor_op_return_script,
    parse_pegin_op_return_script, script_address,
};
use crate::domain::anchor::{AnchorRecord, anchor_key_script};
use crate::domain::crypto::Hash256;
use crate::domain::l1::{L1AnchorRecord, L2AnchorCommitment};
use crate::domain::model::{BitcoinL1Origin, MIN_L1_CONFIRMATIONS};
use crate::ports::settlement::{L1Settlement, ObservedL1PegIn, SettlementError, VerifiedPegIn};
use bitcoin::hashes::Hash;
use bitcoin::{Address, Txid};
use esplora_client::{BlockingClient, EsploraTx};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Whether a deposit confirmed at `block_height` matures inside the L2 Peg-In window
/// `(prev_l1_anchor, current_l1_height]` (`prev_l1_anchor == 0`: everything matured so far).
fn pegin_in_window(block_height: u64, prev_l1_anchor: u64, current_l1_height: u64) -> bool {
    let Some(matured_at) = block_height.checked_add(MIN_L1_CONFIRMATIONS) else {
        return false;
    };
    if prev_l1_anchor == 0 {
        matured_at <= current_l1_height
    } else {
        matured_at > prev_l1_anchor && matured_at <= current_l1_height
    }
}

fn sort_pegins(pegins: &mut [ObservedL1PegIn]) {
    pegins.sort_by(|a, b| {
        (a.origin.l1_block_height, a.origin.l1_txid, a.origin.l1_vout).cmp(&(
            b.origin.l1_block_height,
            b.origin.l1_txid,
            b.origin.l1_vout,
        ))
    });
}

/// Timeout for latency-critical L1 queries made while validating a block (BFT round budget).
pub const FAST_L1_QUERY_TIMEOUT: Duration = Duration::from_millis(500);
/// After a failed fast query, skip further ones for this long (a down Esplora must not
/// cost every block validation another `FAST_L1_QUERY_TIMEOUT`).
const FAST_L1_FAILURE_BACKOFF: Duration = Duration::from_secs(5);
/// Bound on the confirmed-transaction -> QPI1 recipient cache.
const MAX_RECIPIENT_CACHE: usize = 10_000;

/// Confirmed vault deposits carrying a valid QPI1 commitment, refreshed by the poller.
struct PeginSnapshot {
    taken_at: Instant,
    pegins: Vec<ObservedL1PegIn>,
}

/// Deterministic in-memory Bitcoin L1 settlement observer (for local dev/tests).
pub struct StaticL1Settlement {
    tip_height: AtomicU64,
    registered_pegins: RwLock<Vec<ObservedL1PegIn>>,
    latest_anchor_txid: RwLock<Hash256>,
    /// Script reported for unregistered origins while the registry is empty (permissive dev
    /// mode); empty = none, so the node rejects such Peg-Ins.
    default_vault_script: RwLock<Vec<u8>>,
    /// Anchors reported as authorized and mature (tests register them directly).
    anchors: RwLock<Vec<AnchorRecord>>,
}

impl StaticL1Settlement {
    pub fn new(initial_l1_height: u64) -> Self {
        Self {
            tip_height: AtomicU64::new(initial_l1_height),
            registered_pegins: RwLock::new(Vec::new()),
            latest_anchor_txid: RwLock::new([0u8; 32]),
            default_vault_script: RwLock::new(Vec::new()),
            anchors: RwLock::new(Vec::new()),
        }
    }

    /// Reports `record` as an authorized anchor with enough confirmations.
    pub fn register_anchor(&self, record: AnchorRecord) {
        if let Ok(mut guard) = self.anchors.write() {
            guard.push(record);
        }
    }

    /// Permissive mode (empty registry): unregistered origins are reported as paying `script`.
    pub fn set_default_vault_script(&self, script: Vec<u8>) {
        if let Ok(mut guard) = self.default_vault_script.write() {
            *guard = script;
        }
    }

    pub fn set_height(&self, height: u64) {
        self.tip_height.store(height, Ordering::Relaxed);
    }

    pub fn register_pegin(&self, pegin: ObservedL1PegIn) {
        if let Ok(mut guard) = self.registered_pegins.write() {
            guard.push(pegin);
        }
    }

    pub fn set_latest_anchor_txid(&self, txid: Hash256) {
        if let Ok(mut guard) = self.latest_anchor_txid.write() {
            *guard = txid;
        }
    }
}

impl L1Settlement for StaticL1Settlement {
    fn current_l1_height(&self) -> u64 {
        self.tip_height.load(Ordering::Relaxed)
    }

    fn verify_pegin_confirmations(&self, origin: &BitcoinL1Origin) -> Result<u64, SettlementError> {
        let current = self.current_l1_height();
        if origin.l1_block_height > current {
            return Err(SettlementError::OriginNotFound(format!(
                "{}:{} at future L1 height {}",
                hex::encode(origin.l1_txid),
                origin.l1_vout,
                origin.l1_block_height
            )));
        }
        if let Ok(guard) = self.registered_pegins.read()
            && !guard.is_empty()
            && !guard.iter().any(|p| p.origin == *origin)
        {
            return Err(SettlementError::OriginNotFound(format!(
                "{}:{} not present in static L1 registry",
                hex::encode(origin.l1_txid),
                origin.l1_vout
            )));
        }
        Ok(current - origin.l1_block_height)
    }

    fn verify_pegin_output(
        &self,
        origin: &BitcoinL1Origin,
        expected_value: u64,
        expected_recipient_pk_hash: &Hash256,
    ) -> Result<VerifiedPegIn, SettlementError> {
        let confirmations = self.verify_pegin_confirmations(origin)?;
        let mut vault_script = self
            .default_vault_script
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Ok(guard) = self.registered_pegins.read()
            && !guard.is_empty()
        {
            let matched = guard.iter().find(|p| p.origin == *origin).ok_or_else(|| {
                SettlementError::OriginNotFound(format!(
                    "{}:{} not present in static L1 registry",
                    hex::encode(origin.l1_txid),
                    origin.l1_vout
                ))
            })?;
            if matched.amount_sats != expected_value
                || matched.recipient_pk_hash != *expected_recipient_pk_hash
            {
                return Err(SettlementError::InvalidOriginOutput(
                    "static L1 Peg-In amount or recipient mismatch".into(),
                ));
            }
            vault_script = matched.vault_script.clone();
        }
        Ok(VerifiedPegIn {
            confirmations,
            vault_script,
        })
    }

    fn latest_anchor_txid(&self) -> Hash256 {
        self.latest_anchor_txid
            .read()
            .map(|g| *g)
            .unwrap_or([0u8; 32])
    }

    fn anchor_records_since(&self, cursor: usize) -> (Vec<AnchorRecord>, usize) {
        anchor_log_since(&self.anchors, cursor)
    }

    fn fetch_matured_pegins(
        &self,
        prev_l1_anchor: u64,
        current_l1_height: u64,
    ) -> Result<Vec<ObservedL1PegIn>, SettlementError> {
        let Ok(guard) = self.registered_pegins.read() else {
            return Ok(Vec::new());
        };
        let mut out: Vec<ObservedL1PegIn> = guard
            .iter()
            .filter(|p| {
                pegin_in_window(p.origin.l1_block_height, prev_l1_anchor, current_l1_height)
            })
            .cloned()
            .collect();
        sort_pegins(&mut out);
        Ok(out)
    }
}

fn anchor_log_since(log: &RwLock<Vec<AnchorRecord>>, cursor: usize) -> (Vec<AnchorRecord>, usize) {
    match log.read() {
        Ok(guard) => {
            let from = cursor.min(guard.len());
            (guard[from..].to_vec(), guard.len())
        }
        Err(_) => (Vec::new(), cursor),
    }
}

/// One authorized anchor key and how far its address history has been scanned.
struct AnchorKeyScan {
    /// Key-path P2TR the anchor transaction must spend.
    script: bitcoin::ScriptBuf,
    address: Address,
    /// Every confirmed transaction at or below this L1 height was already inspected.
    scanned_through_l1: Option<u64>,
}

/// Authorized anchor carried by `tx`: it spends `key_script` and has an `OP_RETURN` v2 of
/// `chain_id`.
fn anchor_from_tx(
    tx: &EsploraTx,
    key_script: &bitcoin::Script,
    chain_id: u32,
    l1_height: u64,
) -> Option<AnchorRecord> {
    let spends_key = tx.vin.iter().any(|vin| {
        vin.prevout
            .as_ref()
            .is_some_and(|p| p.scriptpubkey.as_script() == key_script)
    });
    if !spends_key {
        return None;
    }
    let claim = tx
        .vout
        .iter()
        .find_map(|o| parse_anchor_op_return_script(&o.scriptpubkey, chain_id))?;
    Some(AnchorRecord {
        l2_height: claim.l2_height,
        l2_block_hash: claim.l2_block_hash,
        l1_height,
        l1_txid: tx.txid.to_byte_array(),
    })
}

/// Reads from Esplora every authorized, mature anchor of `keys` on network `chain_id`
/// (one-shot, for verifiers such as `verify-peg-out-proof --esplora-url`).
pub fn scan_authorized_anchors(
    esplora_url: &str,
    network: BitcoinNetwork,
    chain_id: u32,
    keys: Vec<[u8; 32]>,
) -> Result<Vec<AnchorRecord>, SettlementError> {
    let settlement =
        BitcoinEsploraSettlement::new(EsploraConfig::new(esplora_url, network, chain_id))?;
    settlement.set_anchor_keys(keys);
    settlement.refresh_anchors()?;
    Ok(settlement.anchor_records_since(0).0)
}

/// Configuration for the real Bitcoin L1 Esplora + Taproot settlement connector.
#[derive(Clone)]
pub struct EsploraConfig {
    pub esplora_url: String,
    pub network: BitcoinNetwork,
    pub output_mode: L1OutputMode,
    pub chain_id: u32,
    pub anchor_keypair: Option<TaprootKeypair>,
    pub anchor_fee_sats: u64,
    pub timeout_secs: u64,
    pub initial_l1_height: u64,
}

impl EsploraConfig {
    pub fn new(esplora_url: impl Into<String>, network: BitcoinNetwork, chain_id: u32) -> Self {
        Self {
            esplora_url: esplora_url.into(),
            network,
            output_mode: L1OutputMode::TaprootP2tr,
            chain_id,
            anchor_keypair: None,
            anchor_fee_sats: 1_000,
            timeout_secs: 10,
            initial_l1_height: 0,
        }
    }
}

/// Concrete `L1Settlement` adapter backed by `esplora-client` + `rust-bitcoin` BIP-341 Taproot / BIP-360 P2MR.
pub struct BitcoinEsploraSettlement {
    client: BlockingClient,
    /// Same endpoint with `FAST_L1_QUERY_TIMEOUT`, for queries on the block-validation path.
    fast_client: BlockingClient,
    last_fast_failure: Mutex<Option<Instant>>,
    pegin_snapshot: RwLock<Option<PeginSnapshot>>,
    /// Snapshot older than this is not trusted (milliseconds; set by `spawn_poller`).
    snapshot_max_age_ms: AtomicU64,
    /// Confirmed txid -> QPI1 recipient (`None`: no valid commitment). Immutable per txid.
    recipient_cache: Mutex<HashMap<Txid, Option<Hash256>>>,
    network: BitcoinNetwork,
    output_mode: L1OutputMode,
    chain_id: u32,
    /// Vault scripts to scan (set by the node from the chain's vault schedule).
    watched_vaults: RwLock<Vec<(Vec<u8>, Address)>>,
    anchor_keypair: Option<TaprootKeypair>,
    anchor_fee_sats: u64,
    cached_tip_height: AtomicU64,
    latest_anchor_txid: RwLock<Hash256>,
    /// Genesis anchor keys and their scan progress (R6).
    anchor_keys: Mutex<Vec<AnchorKeyScan>>,
    /// Append-only log of authorized, mature anchors (`anchor_records_since`).
    anchor_log: RwLock<Vec<AnchorRecord>>,
}

impl BitcoinEsploraSettlement {
    pub fn new(config: EsploraConfig) -> Result<Self, SettlementError> {
        if config.network == BitcoinNetwork::Mainnet
            && config.output_mode == L1OutputMode::Bip360P2mr
        {
            return Err(SettlementError::Taproot(
                "BIP-360 P2MR (SegWit v2) is not yet activated on Bitcoin Mainnet; use P2TR on Mainnet or P2MR on Regtest/BIP-360 forks".into(),
            ));
        }

        let client = esplora_client::Builder::new(&config.esplora_url)
            .timeout(Duration::from_secs(config.timeout_secs.max(1)))
            .build_blocking();
        let fast_client = esplora_client::Builder::new(&config.esplora_url)
            .timeout(FAST_L1_QUERY_TIMEOUT)
            .build_blocking();

        Ok(Self {
            client,
            fast_client,
            last_fast_failure: Mutex::new(None),
            pegin_snapshot: RwLock::new(None),
            snapshot_max_age_ms: AtomicU64::new(30_000),
            recipient_cache: Mutex::new(HashMap::new()),
            network: config.network,
            output_mode: config.output_mode,
            chain_id: config.chain_id,
            watched_vaults: RwLock::new(Vec::new()),
            anchor_keypair: config.anchor_keypair,
            anchor_fee_sats: config.anchor_fee_sats,
            cached_tip_height: AtomicU64::new(config.initial_l1_height),
            latest_anchor_txid: RwLock::new([0u8; 32]),
            anchor_keys: Mutex::new(Vec::new()),
            anchor_log: RwLock::new(Vec::new()),
        })
    }

    /// Scans the address history of every anchor key for new authorized anchors with at
    /// least `MIN_L1_CONFIRMATIONS` (newest first, paging until already-scanned heights).
    /// Returns how many anchors were added to the log.
    pub fn refresh_anchors(&self) -> Result<usize, SettlementError> {
        let tip = self.refresh_tip_height()?;
        let Some(mature_through) = tip.checked_sub(MIN_L1_CONFIRMATIONS) else {
            return Ok(0);
        };
        let mut keys = self
            .anchor_keys
            .lock()
            .map_err(|_| SettlementError::Connector("anchor key lock poisoned".into()))?;
        let mut found = Vec::new();
        for key in keys.iter_mut() {
            if key.scanned_through_l1.is_some_and(|s| s >= mature_through) {
                continue;
            }
            self.scan_anchor_key(key, mature_through, &mut found)?;
            key.scanned_through_l1 = Some(mature_through);
        }
        drop(keys);
        let added = found.len();
        if added > 0
            && let Ok(mut log) = self.anchor_log.write()
        {
            found.sort_by_key(|a| (a.l1_height, a.l1_txid));
            log.extend(found);
        }
        Ok(added)
    }

    fn scan_anchor_key(
        &self,
        key: &AnchorKeyScan,
        mature_through: u64,
        found: &mut Vec<AnchorRecord>,
    ) -> Result<(), SettlementError> {
        let mut last_seen: Option<Txid> = None;
        loop {
            let page = self
                .client
                .get_address_txs(&key.address, last_seen)
                .map_err(|e| SettlementError::Connector(e.to_string()))?;
            let mut last_confirmed = None;
            for tx in &page {
                let (true, Some(h)) = (tx.status.confirmed, tx.status.block_height) else {
                    continue;
                };
                let h = u64::from(h);
                if key.scanned_through_l1.is_some_and(|s| h <= s) {
                    // Newest first: everything from here on was inspected before.
                    return Ok(());
                }
                last_confirmed = Some(tx.txid);
                if h > mature_through {
                    continue;
                }
                if let Some(rec) = anchor_from_tx(tx, &key.script, self.chain_id, h) {
                    found.push(rec);
                }
            }
            match last_confirmed {
                Some(txid) => last_seen = Some(txid),
                None => return Ok(()),
            }
        }
    }

    /// Queries the Esplora `/blocks/tip/height` endpoint and updates the atomic cache.
    pub fn refresh_tip_height(&self) -> Result<u64, SettlementError> {
        let tip = u64::from(
            self.client
                .get_height()
                .map_err(|e| SettlementError::Connector(e.to_string()))?,
        );
        self.cached_tip_height.store(tip, Ordering::Relaxed);
        Ok(tip)
    }

    /// Tip query bounded by `FAST_L1_QUERY_TIMEOUT`, skipped for `FAST_L1_FAILURE_BACKOFF`
    /// after a failure; falls back to the cached tip.
    fn fast_refresh_tip_height(&self) -> u64 {
        let cached = self.cached_tip_height.load(Ordering::Relaxed);
        if let Ok(guard) = self.last_fast_failure.lock()
            && guard.is_some_and(|t| t.elapsed() < FAST_L1_FAILURE_BACKOFF)
        {
            return cached;
        }
        match self.fast_client.get_height() {
            Ok(h) => {
                let tip = u64::from(h).max(cached);
                self.cached_tip_height.store(tip, Ordering::Relaxed);
                tip
            }
            Err(e) => {
                tracing::warn!(error = %e, "fast L1 tip query failed; using cached tip");
                if let Ok(mut guard) = self.last_fast_failure.lock() {
                    *guard = Some(Instant::now());
                }
                cached
            }
        }
    }

    /// QPI1 recipient committed by confirmed tx `txid` (cached: confirmed txs are immutable).
    fn pegin_recipient(&self, txid: &Txid) -> Result<Option<Hash256>, SettlementError> {
        if let Ok(cache) = self.recipient_cache.lock()
            && let Some(hit) = cache.get(txid)
        {
            return Ok(*hit);
        }
        let Some(info) = self
            .client
            .get_tx_info(txid)
            .map_err(|e| SettlementError::Connector(e.to_string()))?
        else {
            return Ok(None);
        };
        let recipient = info
            .vout
            .iter()
            .find_map(|o| parse_pegin_op_return_script(&o.scriptpubkey, self.chain_id));
        if info.status.confirmed
            && let Ok(mut cache) = self.recipient_cache.lock()
        {
            if cache.len() >= MAX_RECIPIENT_CACHE {
                cache.clear();
            }
            cache.insert(*txid, recipient);
        }
        Ok(recipient)
    }

    fn watched(&self) -> Vec<(Vec<u8>, Address)> {
        self.watched_vaults
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Every confirmed UTXO of a watched vault carrying a valid QPI1 commitment (live query).
    fn scan_vault_pegins(&self) -> Result<Vec<ObservedL1PegIn>, SettlementError> {
        let mut observed = Vec::new();
        for (script, addr) in self.watched() {
            self.scan_one_vault(&script, &addr, &mut observed)?;
        }
        sort_pegins(&mut observed);
        Ok(observed)
    }

    fn scan_one_vault(
        &self,
        script: &[u8],
        vault_addr: &Address,
        observed: &mut Vec<ObservedL1PegIn>,
    ) -> Result<(), SettlementError> {
        let utxos = self
            .client
            .get_address_utxos(vault_addr)
            .map_err(|e| SettlementError::Connector(e.to_string()))?;
        for utxo in utxos {
            if !utxo.status.confirmed {
                continue;
            }
            let Some(bh) = utxo.status.block_height else {
                continue;
            };
            let Some(recipient_pk_hash) = self.pegin_recipient(&utxo.txid)? else {
                continue;
            };
            observed.push(ObservedL1PegIn {
                origin: BitcoinL1Origin {
                    l1_txid: utxo.txid.to_byte_array(),
                    l1_vout: utxo.vout,
                    l1_block_height: u64::from(bh),
                },
                amount_sats: utxo.value.to_sat(),
                recipient_pk_hash,
                vault_script: script.to_vec(),
            });
        }
        Ok(())
    }

    /// Refreshes the in-memory vault deposit snapshot used off the I/O path.
    pub fn refresh_pegin_snapshot(&self) -> Result<(), SettlementError> {
        if self.watched().is_empty() {
            return Ok(());
        }
        let pegins = self.scan_vault_pegins()?;
        if let Ok(mut guard) = self.pegin_snapshot.write() {
            *guard = Some(PeginSnapshot {
                taken_at: Instant::now(),
                pegins,
            });
        }
        Ok(())
    }

    /// Fresh snapshot deposits, or `None` when there is no snapshot younger than the max age.
    fn fresh_snapshot_pegins(&self) -> Option<Vec<ObservedL1PegIn>> {
        let max_age = Duration::from_millis(self.snapshot_max_age_ms.load(Ordering::Relaxed));
        let guard = self.pegin_snapshot.read().ok()?;
        let snap = guard.as_ref()?;
        (snap.taken_at.elapsed() <= max_age).then(|| snap.pegins.clone())
    }

    /// Spawns a non-blocking background poller keeping `cached_tip_height` (and, with a vault,
    /// the deposit snapshot) updated via `tokio::task::spawn_blocking`, so block validation
    /// can consult L1 state without HTTP I/O.
    pub fn spawn_poller(self: &Arc<Self>, interval: Duration) -> watch::Sender<bool> {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let max_age = (interval * 3).max(Duration::from_secs(5));
        self.snapshot_max_age_ms
            .store(max_age.as_millis() as u64, Ordering::Relaxed);
        let settlement = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let s = Arc::clone(&settlement);
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = s.refresh_tip_height();
                    if let Err(e) = s.refresh_anchors() {
                        tracing::warn!(error = %e, "L1 anchor scan failed");
                    }
                    if let Err(e) = s.refresh_pegin_snapshot() {
                        tracing::warn!(error = %e, "L1 Peg-In snapshot refresh failed");
                    }
                })
                .await;

                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        });
        shutdown_tx
    }

    fn fetch_and_inspect_pegin(
        &self,
        origin: &BitcoinL1Origin,
    ) -> Result<(EsploraTx, u64, Hash256, Vec<u8>), SettlementError> {
        let txid = Txid::from_byte_array(origin.l1_txid);
        let info = self
            .client
            .get_tx_info(&txid)
            .map_err(|e| SettlementError::Connector(e.to_string()))?
            .ok_or_else(|| SettlementError::OriginNotFound(format!("{txid}:{}", origin.l1_vout)))?;

        if !info.status.confirmed {
            return Err(SettlementError::OriginNotFound(format!(
                "{txid}:{} is still unconfirmed on Bitcoin L1",
                origin.l1_vout
            )));
        }
        let Some(bh) = info.status.block_height else {
            return Err(SettlementError::OriginNotFound(format!(
                "{txid}:{} missing confirmed block_height",
                origin.l1_vout
            )));
        };
        if u64::from(bh) != origin.l1_block_height {
            return Err(SettlementError::InvalidOriginOutput(format!(
                "{txid} confirmed at L1 height {bh}, expected {}",
                origin.l1_block_height
            )));
        }

        let vout = info.vout.get(origin.l1_vout as usize).ok_or_else(|| {
            SettlementError::OriginNotFound(format!("{txid}:{} vout out of range", origin.l1_vout))
        })?;

        let vault_script = vout.scriptpubkey.to_bytes();

        let recipient_pk_hash = info
            .vout
            .iter()
            .find_map(|o| parse_pegin_op_return_script(&o.scriptpubkey, self.chain_id))
            .ok_or_else(|| {
                SettlementError::InvalidOriginOutput(format!(
                    "{txid} missing valid QPI1 OP_RETURN recipient commitment for chain_id {:#x}",
                    self.chain_id
                ))
            })?;

        let amount_sats = vout.value.to_sat();
        Ok((info, amount_sats, recipient_pk_hash, vault_script))
    }
}

impl L1Settlement for BitcoinEsploraSettlement {
    fn current_l1_height(&self) -> u64 {
        self.cached_tip_height.load(Ordering::Relaxed)
    }

    fn refresh_l1_height(&self) -> u64 {
        self.fast_refresh_tip_height()
    }

    fn cached_matured_pegins(
        &self,
        prev_l1_anchor: u64,
        current_l1_height: u64,
    ) -> Option<Vec<ObservedL1PegIn>> {
        if self.watched().is_empty() {
            return Some(Vec::new());
        }
        let mut pegins = self.fresh_snapshot_pegins()?;
        pegins.retain(|p| {
            pegin_in_window(p.origin.l1_block_height, prev_l1_anchor, current_l1_height)
        });
        Some(pegins)
    }

    fn verify_pegin_confirmations(&self, origin: &BitcoinL1Origin) -> Result<u64, SettlementError> {
        let _ = self.fetch_and_inspect_pegin(origin)?;
        let tip = self
            .refresh_tip_height()
            .unwrap_or_else(|_| self.current_l1_height());
        if tip < origin.l1_block_height {
            return Err(SettlementError::OriginNotFound(format!(
                "{}:{} block height {} exceeds L1 tip {tip}",
                hex::encode(origin.l1_txid),
                origin.l1_vout,
                origin.l1_block_height
            )));
        }
        Ok(tip - origin.l1_block_height)
    }

    fn verify_pegin_output(
        &self,
        origin: &BitcoinL1Origin,
        expected_value: u64,
        expected_recipient_pk_hash: &Hash256,
    ) -> Result<VerifiedPegIn, SettlementError> {
        // Fast path: a fresh snapshot already proves this exact confirmed vault output.
        let tip = self.current_l1_height();
        if tip >= origin.l1_block_height
            && let Some(snapshot) = self.fresh_snapshot_pegins()
            && let Some(hit) = snapshot.iter().find(|p| {
                p.origin == *origin
                    && p.amount_sats == expected_value
                    && p.recipient_pk_hash == *expected_recipient_pk_hash
            })
        {
            return Ok(VerifiedPegIn {
                confirmations: tip - origin.l1_block_height,
                vault_script: hit.vault_script.clone(),
            });
        }
        let (_info, amount_sats, recipient_pk_hash, vault_script) =
            self.fetch_and_inspect_pegin(origin)?;
        if amount_sats != expected_value {
            return Err(SettlementError::InvalidOriginOutput(format!(
                "L1 output value {amount_sats} sats != claimed L2 Peg-In {expected_value} sats"
            )));
        }
        if &recipient_pk_hash != expected_recipient_pk_hash {
            return Err(SettlementError::InvalidOriginOutput(
                "L1 QPI1 OP_RETURN recipient does not match L2 Peg-In recipient_pk_hash".into(),
            ));
        }

        let tip = self
            .refresh_tip_height()
            .unwrap_or_else(|_| self.current_l1_height());
        if tip < origin.l1_block_height {
            return Err(SettlementError::OriginNotFound(format!(
                "{}:{} block height {} exceeds L1 tip {tip}",
                hex::encode(origin.l1_txid),
                origin.l1_vout,
                origin.l1_block_height
            )));
        }
        Ok(VerifiedPegIn {
            confirmations: tip - origin.l1_block_height,
            vault_script,
        })
    }

    fn set_anchor_keys(&self, keys: Vec<[u8; 32]>) {
        let scans: Vec<AnchorKeyScan> = keys
            .iter()
            .filter_map(|k| {
                let script = anchor_key_script(k).ok()?;
                let address =
                    Address::from_script(&script, self.network.to_bitcoin_network()).ok()?;
                Some(AnchorKeyScan {
                    script,
                    address,
                    scanned_through_l1: None,
                })
            })
            .collect();
        if let Ok(mut guard) = self.anchor_keys.lock() {
            // Same key set again (main pre-scans before the node starts): keep the progress.
            let same = guard.len() == scans.len()
                && guard.iter().zip(&scans).all(|(a, b)| a.script == b.script);
            if !same {
                *guard = scans;
            }
        }
    }

    fn anchor_records_since(&self, cursor: usize) -> (Vec<AnchorRecord>, usize) {
        anchor_log_since(&self.anchor_log, cursor)
    }

    fn set_watched_vaults(&self, scripts: Vec<Vec<u8>>) {
        let resolved: Vec<(Vec<u8>, Address)> = scripts
            .into_iter()
            .filter_map(|s| match script_address(&s, self.network) {
                Ok(addr) => Some((s, addr)),
                Err(e) => {
                    tracing::warn!(error = %e, "vault script has no address; not watched");
                    None
                }
            })
            .collect();
        if let Ok(mut guard) = self.watched_vaults.write() {
            *guard = resolved;
        }
    }

    fn latest_anchor_txid(&self) -> Hash256 {
        self.latest_anchor_txid
            .read()
            .map(|g| *g)
            .unwrap_or([0u8; 32])
    }

    fn fetch_matured_pegins(
        &self,
        prev_l1_anchor: u64,
        current_l1_height: u64,
    ) -> Result<Vec<ObservedL1PegIn>, SettlementError> {
        let mut pegins = self.scan_vault_pegins()?;
        pegins.retain(|p| {
            pegin_in_window(p.origin.l1_block_height, prev_l1_anchor, current_l1_height)
        });
        Ok(pegins)
    }

    fn publish_anchor_commitment(
        &self,
        commitment: &L2AnchorCommitment,
    ) -> Result<L1AnchorRecord, SettlementError> {
        let kp = self.anchor_keypair.as_ref().ok_or_else(|| {
            SettlementError::NotConfigured(
                "Bitcoin L1 anchor keypair (--l1-anchor-sk) is not configured".into(),
            )
        })?;

        let signer_addr = kp
            .p2tr_address(self.network)
            .map_err(|e| SettlementError::Taproot(e.to_string()))?;
        let signer_spk = kp
            .p2tr_script_pubkey()
            .map_err(|e| SettlementError::Taproot(e.to_string()))?;

        let utxos = self
            .client
            .get_address_utxos(&signer_addr)
            .map_err(|e| SettlementError::Connector(e.to_string()))?;

        let min_needed = ANCHOR_DUST_SATS.saturating_add(self.anchor_fee_sats);
        let funding_utxo = utxos
            .into_iter()
            .find(|u| u.status.confirmed && u.value.to_sat() >= min_needed)
            .ok_or_else(|| {
                SettlementError::Connector(format!(
                    "no confirmed funding UTXO >= {min_needed} sats found on anchor address {signer_addr}"
                ))
            })?;

        let funding = L1FundingUtxo {
            txid: funding_utxo.txid,
            vout: funding_utxo.vout,
            value_sats: funding_utxo.value.to_sat(),
            script_pubkey: signer_spk.clone(),
        };

        let (tx, anchor_spk) = match self.output_mode {
            L1OutputMode::TaprootP2tr => build_and_sign_taproot_anchor_tx(
                kp,
                None,
                &funding,
                commitment,
                self.anchor_fee_sats,
                signer_spk,
            ),
            L1OutputMode::Bip360P2mr => build_and_sign_p2mr_anchor_tx(
                kp,
                &funding,
                commitment,
                self.anchor_fee_sats,
                signer_spk,
            ),
        }
        .map_err(|e| SettlementError::Taproot(e.to_string()))?;

        let txid = self
            .client
            .broadcast(&tx)
            .map_err(|e| SettlementError::Connector(e.to_string()))?;
        let txid_bytes = txid.to_byte_array();

        if let Ok(mut guard) = self.latest_anchor_txid.write() {
            *guard = txid_bytes;
        }

        Ok(L1AnchorRecord {
            commitment: commitment.clone(),
            bitcoin_txid: txid_bytes,
            bitcoin_txid_display: txid.to_string(),
            taproot_script_pubkey_hex: hex::encode(anchor_spk.as_bytes()),
            broadcast: true,
        })
    }

    fn broadcast_raw_tx_hex(&self, tx_hex: &str) -> Result<Hash256, SettlementError> {
        let raw = hex::decode(tx_hex.trim())
            .map_err(|e| SettlementError::Taproot(format!("invalid raw tx hex: {e}")))?;
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).map_err(|e| {
            SettlementError::Taproot(format!("invalid raw tx consensus encoding: {e}"))
        })?;
        let txid = self
            .client
            .broadcast(&tx)
            .map_err(|e| SettlementError::Connector(e.to_string()))?;
        Ok(txid.to_byte_array())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn esplora(vault: Option<&str>) -> BitcoinEsploraSettlement {
        // Unroutable endpoint: these tests must never perform (or wait on) network I/O.
        let cfg = EsploraConfig::new("http://127.0.0.1:9", BitcoinNetwork::Regtest, 1);
        let s = BitcoinEsploraSettlement::new(cfg).unwrap();
        if let Some(addr) = vault {
            let script = Address::from_str(addr)
                .unwrap()
                .assume_checked()
                .script_pubkey()
                .into_bytes();
            s.set_watched_vaults(vec![script]);
        }
        s
    }

    #[test]
    fn cached_pegins_are_unknown_without_a_fresh_snapshot() {
        let vault = "bcrt1p9h6tqrjv86ltpq0us4q4w7ravzg94fzzuurvq0nnm8plg7f94uwqp5tfhu";
        let s = esplora(Some(vault));
        assert!(s.cached_matured_pegins(0, 200).is_none(), "no snapshot yet");

        let deposit = |h| ObservedL1PegIn {
            origin: BitcoinL1Origin {
                l1_txid: [h as u8; 32],
                l1_vout: 0,
                l1_block_height: h,
            },
            amount_sats: 1_000,
            recipient_pk_hash: [1; 32],
            vault_script: vec![0x51],
        };
        *s.pegin_snapshot.write().unwrap() = Some(PeginSnapshot {
            taken_at: Instant::now(),
            pegins: vec![deposit(100), deposit(150)],
        });
        // Window (110, 160]: only the deposit maturing at 156 is in it.
        let got = s.cached_matured_pegins(110, 160).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].origin.l1_block_height, 150);

        s.snapshot_max_age_ms.store(0, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(2));
        assert!(
            s.cached_matured_pegins(110, 160).is_none(),
            "stale snapshot"
        );
    }

    #[test]
    fn cached_pegins_without_vault_are_empty() {
        assert_eq!(
            esplora(None).cached_matured_pegins(0, 200),
            Some(Vec::new())
        );
    }

    #[test]
    fn pegin_window_bounds() {
        assert!(pegin_in_window(100, 0, 106));
        assert!(!pegin_in_window(100, 0, 105));
        assert!(!pegin_in_window(100, 106, 120), "already anchored");
        assert!(pegin_in_window(100, 105, 106));
        assert!(!pegin_in_window(u64::MAX, 0, u64::MAX));
    }
}
