use crate::adapters::anchor_signer::{
    AnchorRefusal, AnchorSignRequest, AnchorSigner, LocalSigner, RoundResult, RoundTiming,
    catch_up_chain, collect_signatures, random_subset,
};
use crate::adapters::bitcoin_taproot::{
    ANCHOR_DUST_SATS, BitcoinNetwork, L1FundingUtxo, L1OutputMode, TaprootKeypair,
    build_unsigned_anchor_tx, parse_anchor_op_return_script, parse_pegin_op_return_script,
    script_address,
};
use crate::adapters::observability::QtreexoMetrics;
use crate::adapters::threshold_spend;
use crate::domain::anchor::{AnchorRecord, AnchoringRules};
use crate::domain::anchor_recovery::{
    KeyEpochs, OutputKey, RecoveryRecord, SignerPolicy, p2tr_output_key, p2tr_script,
    parse_recovery_tx,
};
use crate::domain::crypto::Hash256;
use crate::domain::l1::{L1AnchorRecord, L2AnchorCommitment};
use crate::domain::model::{BitcoinL1Origin, MIN_L1_CONFIRMATIONS};
use crate::ports::settlement::{
    EpochProofSource, L1Settlement, ObservedL1PegIn, SettlementError, VerifiedPegIn,
};
use bitcoin::hashes::Hash;
use bitcoin::{Address, Txid};
use esplora_client::{BlockingClient, EsploraTx};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    /// Anchors reported as mature (tests register them directly).
    anchors: RwLock<Vec<AnchorRecord>>,
    /// Recovery transactions reported as mature.
    recoveries: RwLock<Vec<RecoveryRecord>>,
    /// Whether the (simulated) initial anchor scan finished.
    scan_ready: AtomicBool,
}

impl StaticL1Settlement {
    pub fn new(initial_l1_height: u64) -> Self {
        Self {
            tip_height: AtomicU64::new(initial_l1_height),
            registered_pegins: RwLock::new(Vec::new()),
            latest_anchor_txid: RwLock::new([0u8; 32]),
            default_vault_script: RwLock::new(Vec::new()),
            anchors: RwLock::new(Vec::new()),
            recoveries: RwLock::new(Vec::new()),
            scan_ready: AtomicBool::new(true),
        }
    }

    /// Simulates an initial anchor scan still running (`false`) or finished.
    pub fn set_anchor_scan_ready(&self, ready: bool) {
        self.scan_ready.store(ready, Ordering::Relaxed);
    }

    /// Reports `record` as a recovery transaction with enough confirmations.
    pub fn register_recovery(&self, record: RecoveryRecord) {
        if let Ok(mut guard) = self.recoveries.write() {
            guard.push(record);
        }
    }

    /// Reports `record` as an anchor with enough confirmations.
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

    fn anchor_scan_ready(&self) -> bool {
        self.scan_ready.load(Ordering::Relaxed)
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

    fn recovery_records_since(&self, cursor: usize) -> (Vec<RecoveryRecord>, usize) {
        anchor_log_since(&self.recoveries, cursor)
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

fn anchor_log_since<T: Clone>(log: &RwLock<Vec<T>>, cursor: usize) -> (Vec<T>, usize) {
    match log.read() {
        Ok(guard) => {
            let from = cursor.min(guard.len());
            (guard[from..].to_vec(), guard.len())
        }
        Err(_) => (Vec::new(), cursor),
    }
}

/// One P2TR output key (anchor key or recovery script) and how far its address history has
/// been scanned.
struct KeyScan {
    output_key: OutputKey,
    address: Address,
    /// Every confirmed transaction at or below this L1 height was already inspected.
    scanned_through_l1: Option<u64>,
}

/// Anchoring rules and scan progress (R6/R7).
struct AnchorScanState {
    genesis: KeyEpochs,
    anchor_scans: Vec<KeyScan>,
    recovery_scans: Vec<KeyScan>,
    /// Mature recovery records seen so far (deduplicated by txid).
    recoveries: Vec<RecoveryRecord>,
    /// Epochs including recoveries with a single confirmation: the Bridge switches its signing
    /// key as soon as a recovery is mined (PROTOCOL.md §6.4).
    signing_epochs: KeyEpochs,
}

impl AnchorScanState {
    fn epochs(&self) -> KeyEpochs {
        self.genesis.clone().with_recoveries(&self.recoveries)
    }
}

fn spends_output_key(tx: &EsploraTx, key: &OutputKey) -> bool {
    tx.vin.iter().any(|vin| {
        vin.prevout
            .as_ref()
            .is_some_and(|p| p2tr_output_key(p.scriptpubkey.as_bytes()) == Some(*key))
    })
}

/// Anchor carried by `tx`: it spends the anchor key `signer` and has an `OP_RETURN` v2 of
/// `chain_id`. Whether `signer` was authorized at `l1_height` is the index's decision.
fn anchor_from_tx(
    tx: &EsploraTx,
    signer: &OutputKey,
    chain_id: u32,
    l1_height: u64,
) -> Option<AnchorRecord> {
    if !spends_output_key(tx, signer) {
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
        signer: *signer,
    })
}

/// Recovery transaction carried by `tx`, which must spend the recovery script `recovery_key`.
fn recovery_from_tx(
    tx: &EsploraTx,
    recovery_key: &OutputKey,
    chain_id: u32,
    l1_height: u64,
) -> Option<RecoveryRecord> {
    if !spends_output_key(tx, recovery_key) {
        return None;
    }
    let prevouts: Vec<&[u8]> = tx
        .vin
        .iter()
        .filter_map(|v| v.prevout.as_ref().map(|p| p.scriptpubkey.as_bytes()))
        .collect();
    let outputs: Vec<&[u8]> = tx.vout.iter().map(|o| o.scriptpubkey.as_bytes()).collect();
    parse_recovery_tx(
        &prevouts,
        &outputs,
        chain_id,
        l1_height,
        tx.txid.to_byte_array(),
    )
}

/// What a one-shot Esplora read of a network's anchoring history returns.
pub struct AnchoringHistory {
    /// Mature anchors of every key that was ever authorized (filter with the epochs).
    pub anchors: Vec<AnchorRecord>,
    /// Mature recovery transactions.
    pub recoveries: Vec<RecoveryRecord>,
}

/// Reads from Esplora the recovery chain and every mature anchor of network `chain_id`
/// (one-shot, for verifiers such as `verify-peg-out-proof --esplora-url`).
pub fn scan_authorized_anchors(
    esplora_url: &str,
    network: BitcoinNetwork,
    chain_id: u32,
    rules: &AnchoringRules,
) -> Result<AnchoringHistory, SettlementError> {
    let settlement =
        BitcoinEsploraSettlement::new(EsploraConfig::new(esplora_url, network, chain_id))?;
    settlement.set_anchoring(rules);
    settlement.refresh_anchors()?;
    Ok(AnchoringHistory {
        anchors: settlement.anchor_records_since(0).0,
        recoveries: settlement.recovery_records_since(0).0,
    })
}

/// Who signs the next anchor (see [`BitcoinEsploraSettlement::signing_plan`]).
pub struct SigningPlan {
    pub policy: SignerPolicy,
    /// Local signers of the policy's keys first, then every remote signer.
    pub signers: Vec<Arc<dyn AnchorSigner>>,
    /// x-only keys of the local signers in `signers`.
    pub local_keys: Vec<[u8; 32]>,
}

/// Configuration for the real Bitcoin L1 Esplora + Taproot settlement connector.
#[derive(Clone)]
pub struct EsploraConfig {
    pub esplora_url: String,
    pub network: BitcoinNetwork,
    pub output_mode: L1OutputMode,
    pub chain_id: u32,
    /// Anchor signer keys held by this Bridge (R8: a threshold of the policy in force signs).
    /// Production keeps none here: the signers are remote (D38).
    pub anchor_keypairs: Vec<TaprootKeypair>,
    /// Remote `qtreexo anchor-signer`s asked for every anchor (R8b, `--l1-anchor-signer`).
    pub remote_signers: Vec<Arc<dyn AnchorSigner>>,
    /// Round timeout and grace after the threshold-th valid signature (D40).
    pub signer_timing: RoundTiming,
    /// Signer policies beyond those of the genesis and the release amendments: the ones
    /// installed by recovery transactions, which appear on Bitcoin only as output keys.
    pub anchor_policies: Vec<SignerPolicy>,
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
            anchor_keypairs: Vec::new(),
            remote_signers: Vec::new(),
            signer_timing: RoundTiming::default(),
            anchor_policies: Vec::new(),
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
    /// In-process signers of the keys this Bridge holds, with their x-only keys.
    local_signers: Vec<([u8; 32], Arc<dyn AnchorSigner>)>,
    remote_signers: Vec<Arc<dyn AnchorSigner>>,
    signer_timing: RoundTiming,
    metrics: QtreexoMetrics,
    /// Configured signer policies plus those named by the anchoring rules (`set_anchoring`).
    anchor_policies: RwLock<Vec<SignerPolicy>>,
    anchor_fee_sats: u64,
    cached_tip_height: AtomicU64,
    latest_anchor_txid: RwLock<Hash256>,
    /// Anchoring rules and scan progress (R6/R7); `None` until `set_anchoring`.
    anchor_scan: Mutex<Option<AnchorScanState>>,
    /// Append-only log of mature anchors of ever-authorized keys (`anchor_records_since`).
    anchor_log: RwLock<Vec<AnchorRecord>>,
    /// Append-only log of mature recovery transactions (`recovery_records_since`).
    recovery_log: RwLock<Vec<RecoveryRecord>>,
    anchor_scan_ready: AtomicBool,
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

        let local_signers = config
            .anchor_keypairs
            .into_iter()
            .map(|kp| {
                let signer = LocalSigner::new(kp).map_err(SettlementError::Taproot)?;
                let x = signer
                    .x_only()
                    .ok_or_else(|| SettlementError::Taproot("invalid anchor key".into()))?;
                Ok((x, Arc::new(signer) as Arc<dyn AnchorSigner>))
            })
            .collect::<Result<Vec<_>, SettlementError>>()?;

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
            local_signers,
            remote_signers: config.remote_signers,
            signer_timing: config.signer_timing,
            metrics: QtreexoMetrics::from_global(),
            anchor_policies: RwLock::new(config.anchor_policies),
            anchor_fee_sats: config.anchor_fee_sats,
            cached_tip_height: AtomicU64::new(config.initial_l1_height),
            latest_anchor_txid: RwLock::new([0u8; 32]),
            anchor_scan: Mutex::new(None),
            anchor_log: RwLock::new(Vec::new()),
            recovery_log: RwLock::new(Vec::new()),
            anchor_scan_ready: AtomicBool::new(false),
        })
    }

    fn key_scan(&self, output_key: OutputKey) -> Option<KeyScan> {
        let address =
            Address::from_script(&p2tr_script(&output_key), self.network.to_bitcoin_network())
                .ok()?;
        Some(KeyScan {
            output_key,
            address,
            scanned_through_l1: None,
        })
    }

    /// Adds a scan entry for every key in `keys` not scanned yet. Returns how many were added.
    fn ensure_scans(&self, scans: &mut Vec<KeyScan>, keys: &[OutputKey]) -> usize {
        let mut added = 0;
        for key in keys {
            if !scans.iter().any(|s| s.output_key == *key)
                && let Some(scan) = self.key_scan(*key)
            {
                scans.push(scan);
                added += 1;
            }
        }
        added
    }

    /// Scans the recovery chain and the address history of every anchor key that was ever
    /// authorized, for transactions with at least `MIN_L1_CONFIRMATIONS` (newest first, paging
    /// until already-scanned heights). Returns how many anchors were added to the log.
    pub fn refresh_anchors(&self) -> Result<usize, SettlementError> {
        let tip = self.refresh_tip_height()?;
        let Some(mature_through) = tip.checked_sub(MIN_L1_CONFIRMATIONS) else {
            return Ok(0);
        };
        let mut guard = self
            .anchor_scan
            .lock()
            .map_err(|_| SettlementError::Connector("anchor scan lock poisoned".into()))?;
        let Some(state) = guard.as_mut() else {
            return Ok(0);
        };

        // Recovery chain first: each applied recovery may name a new recovery script to scan.
        let mut tentative = Vec::new();
        let mut new_recoveries = Vec::new();
        loop {
            for scan in state.recovery_scans.iter_mut() {
                let key = scan.output_key;
                let mut found = Vec::new();
                self.scan_address(scan, mature_through, true, |tx, h, mature| {
                    if let Some(rec) = recovery_from_tx(tx, &key, self.chain_id, h) {
                        if mature {
                            found.push(rec);
                        } else {
                            tentative.push(rec);
                        }
                    }
                })?;
                for rec in found {
                    if !state.recoveries.iter().any(|r| r.l1_txid == rec.l1_txid) {
                        state.recoveries.push(rec.clone());
                        new_recoveries.push(rec);
                    }
                }
            }
            let keys = state.epochs().recovery_keys().to_vec();
            if self.ensure_scans(&mut state.recovery_scans, &keys) == 0 {
                break;
            }
        }
        let epochs = state.epochs();
        let mut with_tentative = state.recoveries.clone();
        with_tentative.extend(tentative);
        state.signing_epochs = state.genesis.clone().with_recoveries(&with_tentative);

        self.ensure_scans(&mut state.anchor_scans, &epochs.all_anchor_keys());
        let mut found = Vec::new();
        for scan in state.anchor_scans.iter_mut() {
            let key = scan.output_key;
            self.scan_address(scan, mature_through, false, |tx, h, mature| {
                if mature && let Some(rec) = anchor_from_tx(tx, &key, self.chain_id, h) {
                    found.push(rec);
                }
            })?;
        }
        drop(guard);

        if !new_recoveries.is_empty()
            && let Ok(mut log) = self.recovery_log.write()
        {
            new_recoveries.sort_by_key(|r| (r.l1_height, r.l1_txid));
            log.extend(new_recoveries);
        }
        let added = found.len();
        if added > 0
            && let Ok(mut log) = self.anchor_log.write()
        {
            found.sort_by_key(|a| (a.l1_height, a.l1_txid));
            log.extend(found);
        }
        self.anchor_scan_ready.store(true, Ordering::Relaxed);
        Ok(added)
    }

    /// Visits every confirmed transaction of `scan`'s address newer than its scan progress
    /// (`mature`: at or below `mature_through`), then records the new progress.
    fn scan_address(
        &self,
        scan: &mut KeyScan,
        mature_through: u64,
        want_immature: bool,
        mut visit: impl FnMut(&EsploraTx, u64, bool),
    ) -> Result<(), SettlementError> {
        if scan.scanned_through_l1.is_some_and(|s| s >= mature_through) {
            if !want_immature {
                return Ok(());
            }
            // Nothing new can be mature; still visit the newest page for immature ones.
            let page = self
                .client
                .get_address_txs(&scan.address, None)
                .map_err(|e| SettlementError::Connector(e.to_string()))?;
            for tx in &page {
                if let (true, Some(h)) = (tx.status.confirmed, tx.status.block_height)
                    && u64::from(h) > mature_through
                {
                    visit(tx, u64::from(h), false);
                }
            }
            return Ok(());
        }
        let mut last_seen: Option<Txid> = None;
        'pages: loop {
            let page = self
                .client
                .get_address_txs(&scan.address, last_seen)
                .map_err(|e| SettlementError::Connector(e.to_string()))?;
            let mut last_confirmed = None;
            for tx in &page {
                let (true, Some(h)) = (tx.status.confirmed, tx.status.block_height) else {
                    continue;
                };
                let h = u64::from(h);
                if scan.scanned_through_l1.is_some_and(|s| h <= s) {
                    // Newest first: everything from here on was inspected before.
                    break 'pages;
                }
                last_confirmed = Some(tx.txid);
                visit(tx, h, h <= mature_through);
            }
            match last_confirmed {
                Some(txid) => last_seen = Some(txid),
                None => break,
            }
        }
        scan.scanned_through_l1 = Some(mature_through);
        Ok(())
    }

    /// The policy that anchors and who is asked to sign: a known policy whose script is in
    /// the anchor set in force (counting recoveries with a single confirmation) for which the
    /// local keys it contains plus the remote signers can reach `threshold`. Every one of
    /// them is asked; the witness takes a random `threshold` of the valid answers (PROTOCOL.md §5.5).
    /// On a network without anchoring rules and no configured policy, the first local key
    /// alone (1 of 1).
    pub fn signing_plan(&self) -> Result<SigningPlan, SettlementError> {
        if self.local_signers.is_empty() && self.remote_signers.is_empty() {
            return Err(SettlementError::NotConfigured(
                "no Bitcoin L1 anchor signers: --l1-anchor-signer (remote) or --l1-anchor-sk \
                 (local keys)"
                    .into(),
            ));
        }
        let current: Option<Vec<OutputKey>> = self
            .anchor_scan
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.signing_epochs.current_keys().to_vec()));
        let mut policies = self
            .anchor_policies
            .read()
            .map(|p| p.clone())
            .unwrap_or_default();
        if policies.is_empty()
            && current.is_none()
            && let Some((first, _)) = self.local_signers.first()
        {
            policies.push(SignerPolicy::new(vec![*first], 1));
        }
        let remote = self.remote_signers.len();
        let mut best_short: Option<(SignerPolicy, usize)> = None;
        for policy in policies {
            if let Some(current) = &current {
                let in_force = policy.output_key().is_ok_and(|k| current.contains(&k));
                if !in_force {
                    continue;
                }
            }
            let mine: Vec<&([u8; 32], Arc<dyn AnchorSigner>)> = self
                .local_signers
                .iter()
                .filter(|(x, _)| policy.keys.contains(x))
                .collect();
            if mine.len() + remote >= usize::from(policy.threshold) {
                return Ok(SigningPlan {
                    local_keys: mine.iter().map(|(x, _)| *x).collect(),
                    signers: mine
                        .iter()
                        .map(|(_, s)| s.clone())
                        .chain(self.remote_signers.iter().cloned())
                        .collect(),
                    policy,
                });
            }
            if best_short.as_ref().is_none_or(|(_, n)| mine.len() > *n) {
                best_short = Some((policy, mine.len()));
            }
        }
        Err(SettlementError::NotConfigured(match best_short {
            Some((policy, n)) => format!(
                "the anchor signer policy in force ({} of {}) needs {} signatures and this \
                 Bridge holds {n} of its keys (--l1-anchor-sk) and {remote} remote signers \
                 (--l1-anchor-signer)",
                policy.threshold,
                policy.keys.len(),
                policy.threshold
            ),
            None => "no known anchor signer policy is in the anchor set in force: pass the one \
                     a recovery installed with --l1-anchor-policy"
                .into(),
        }))
    }

    /// One signing round for `commitment` spending `funding`: asks every signer of the plan,
    /// sends a catch-up chain of epoch proofs to the signers whose own node lags in the ZK
    /// state chain, and finalizes the witness with a random `threshold` of the valid
    /// signatures (D40).
    fn sign_anchor(
        &self,
        plan: &SigningPlan,
        funding: &L1FundingUtxo,
        commitment: &L2AnchorCommitment,
        epochs: &dyn EpochProofSource,
    ) -> Result<bitcoin::Transaction, SettlementError> {
        let taproot = |e: crate::adapters::bitcoin_taproot::BitcoinL1Error| {
            SettlementError::Taproot(e.to_string())
        };
        let policy = &plan.policy;
        let threshold = usize::from(policy.threshold);
        let (mut tx, _) = build_unsigned_anchor_tx(
            self.output_mode,
            funding,
            commitment,
            self.anchor_fee_sats,
            funding.script_pubkey.clone(),
        )
        .map_err(taproot)?;
        let prevouts = [funding.to_prevout()];
        let msg = threshold_spend::leaf_sighash(&tx, 0, &prevouts, policy).map_err(taproot)?;
        let height = commitment.l2_height;
        let proofs = match &commitment.zk_anchor {
            Some(ext) => {
                let chain = catch_up_chain(
                    epochs.epoch_proofs_ending_in(ext.epoch_start_height - 1, height),
                    ext.epoch_start_height - 1,
                );
                if chain.last().map(|p| p.public_inputs.end_height) != Some(height) {
                    return Err(SettlementError::NotConfigured(format!(
                        "the epoch proof ending at L2 height {height} is not stored"
                    )));
                }
                chain
            }
            None => Vec::new(),
        };
        let base = Arc::new(
            AnchorSignRequest::new(&tx, &prevouts, policy, commitment, &proofs)
                .map_err(SettlementError::Taproot)?,
        );
        let requests = vec![base.clone(); plan.signers.len()];
        let mut got =
            collect_signatures(&plan.signers, &requests, &msg, policy, self.signer_timing);
        if got.signatures.len() < threshold && commitment.zk_anchor.is_some() {
            let mut idx = Vec::new();
            let mut reqs = Vec::new();
            for (i, r) in got.results.iter().enumerate() {
                if let Some(RoundResult::Refused(AnchorRefusal::ZkStateGap { known_height })) = r {
                    let chain = catch_up_chain(
                        epochs.epoch_proofs_ending_in(*known_height, height),
                        *known_height,
                    );
                    if chain.is_empty() {
                        continue;
                    }
                    idx.push(i);
                    reqs.push(Arc::new(
                        base.with_epoch_proofs(&chain)
                            .map_err(SettlementError::Taproot)?,
                    ));
                }
            }
            if !idx.is_empty() {
                let signers: Vec<Arc<dyn AnchorSigner>> =
                    idx.iter().map(|i| plan.signers[*i].clone()).collect();
                let again = collect_signatures(&signers, &reqs, &msg, policy, self.signer_timing);
                for sig in again.signatures {
                    if !got.signatures.iter().any(|(k, _)| *k == sig.0) {
                        got.signatures.push(sig);
                    }
                }
                for (j, i) in idx.into_iter().enumerate() {
                    got.results[i] = again.results[j].clone();
                }
            }
        }
        let mut failures = Vec::new();
        for (signer, result) in plan.signers.iter().zip(&got.results) {
            let result = result.clone().unwrap_or(RoundResult::Timeout);
            let label = signer.label();
            self.metrics.record_anchor_signature(&label, result.label());
            match &result {
                RoundResult::Ok => {}
                RoundResult::Refused(r) => failures.push(format!("{label}: {r}")),
                RoundResult::Unreachable(e) => failures.push(format!("{label}: {e}")),
                other => failures.push(format!("{label}: {}", other.label())),
            }
        }
        self.metrics
            .set_anchor_signers(got.signatures.len() as u64, threshold as u64);
        if got.signatures.len() < threshold {
            tracing::error!(
                alert = "anchor_signers_below_threshold",
                l2_height = height,
                valid = got.signatures.len(),
                threshold,
                failures = %failures.join("; "),
                "anchor signers below the threshold: no anchor this round"
            );
            return Err(SettlementError::Connector(format!(
                "{} of {threshold} anchor signatures ({})",
                got.signatures.len(),
                failures.join("; ")
            )));
        }
        if !failures.is_empty() {
            tracing::warn!(
                l2_height = height,
                failures = %failures.join("; "),
                "some anchor signers did not sign"
            );
        }
        let chosen = random_subset(got.signatures, threshold);
        threshold_spend::finalize_input(&mut tx, 0, &prevouts, policy, &chosen).map_err(taproot)?;
        Ok(tx)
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

    fn set_anchoring(&self, rules: &AnchoringRules) {
        if let Ok(mut policies) = self.anchor_policies.write() {
            for p in rules.known_policies() {
                if !policies.contains(&p) {
                    policies.push(p);
                }
            }
        }
        let genesis = match rules.key_epochs() {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(error = %e, "invalid anchoring parameters; anchors not scanned");
                return;
            }
        };
        if genesis.is_unrestricted() {
            return;
        }
        if let Ok(mut guard) = self.anchor_scan.lock() {
            // Same rules again (main pre-scans before the node starts): keep the progress.
            if guard.as_ref().is_some_and(|s| s.genesis == genesis) {
                return;
            }
            let mut state = AnchorScanState {
                genesis: genesis.clone(),
                anchor_scans: Vec::new(),
                recovery_scans: Vec::new(),
                recoveries: Vec::new(),
                signing_epochs: genesis.clone(),
            };
            self.ensure_scans(&mut state.anchor_scans, &genesis.all_anchor_keys());
            self.ensure_scans(&mut state.recovery_scans, genesis.recovery_keys());
            *guard = Some(state);
        }
    }

    fn recovery_records_since(&self, cursor: usize) -> (Vec<RecoveryRecord>, usize) {
        anchor_log_since(&self.recovery_log, cursor)
    }

    fn anchor_scan_ready(&self) -> bool {
        self.anchor_scan.lock().is_ok_and(|g| g.is_none())
            || self.anchor_scan_ready.load(Ordering::Relaxed)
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
        epochs: &dyn EpochProofSource,
    ) -> Result<L1AnchorRecord, SettlementError> {
        let plan = self.signing_plan()?;

        let signer_spk = plan
            .policy
            .script_pubkey()
            .map_err(|e| SettlementError::Taproot(e.to_string()))?;
        let signer_addr = Address::from_script(&signer_spk, self.network.to_bitcoin_network())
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
            script_pubkey: signer_spk,
        };

        let mut commitment = commitment.clone();
        let tx = loop {
            match self.sign_anchor(&plan, &funding, &commitment, epochs) {
                Ok(tx) => break tx,
                // The signers verify the ZK part on their own nodes; the block itself still
                // deserves an anchor (PROTOCOL.md §5.4).
                Err(e) if commitment.zk_anchor.is_some() => {
                    tracing::warn!(
                        l2_height = commitment.l2_height,
                        error = %e,
                        "QTRZ anchor did not gather the threshold; anchoring the same height as QTRX"
                    );
                    commitment.zk_anchor = None;
                }
                Err(e) => return Err(e),
            }
        };
        let anchor_spk = tx.output[0].script_pubkey.clone();

        let txid = self
            .client
            .broadcast(&tx)
            .map_err(|e| SettlementError::Connector(e.to_string()))?;
        let txid_bytes = txid.to_byte_array();

        if let Ok(mut guard) = self.latest_anchor_txid.write() {
            *guard = txid_bytes;
        }

        Ok(L1AnchorRecord {
            commitment,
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
