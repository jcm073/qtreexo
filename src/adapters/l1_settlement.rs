use crate::adapters::bitcoin_taproot::{
    ANCHOR_DUST_SATS, BitcoinNetwork, L1FundingUtxo, L1OutputMode, TaprootKeypair,
    build_and_sign_p2mr_anchor_tx, build_and_sign_taproot_anchor_tx, parse_pegin_op_return_script,
};
use crate::domain::crypto::Hash256;
use crate::domain::l1::{L1AnchorRecord, L2AnchorCommitment};
use crate::domain::model::{BitcoinL1Origin, MIN_L1_CONFIRMATIONS};
use crate::ports::settlement::{L1Settlement, ObservedL1PegIn, SettlementError};
use bitcoin::hashes::Hash;
use bitcoin::{Address, ScriptBuf, Txid};
use esplora_client::{BlockingClient, EsploraTx};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;

/// Deterministic in-memory Bitcoin L1 settlement observer (for local dev/tests).
pub struct StaticL1Settlement {
    tip_height: AtomicU64,
    registered_pegins: RwLock<Vec<ObservedL1PegIn>>,
    latest_anchor_txid: RwLock<Hash256>,
}

impl StaticL1Settlement {
    pub fn new(initial_l1_height: u64) -> Self {
        Self {
            tip_height: AtomicU64::new(initial_l1_height),
            registered_pegins: RwLock::new(Vec::new()),
            latest_anchor_txid: RwLock::new([0u8; 32]),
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
    ) -> Result<u64, SettlementError> {
        let confs = self.verify_pegin_confirmations(origin)?;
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
        }
        Ok(confs)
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
        let Ok(guard) = self.registered_pegins.read() else {
            return Ok(Vec::new());
        };
        let mut out: Vec<ObservedL1PegIn> = guard
            .iter()
            .filter(|p| {
                let Some(matured_at) = p.origin.l1_block_height.checked_add(MIN_L1_CONFIRMATIONS)
                else {
                    return false;
                };
                if prev_l1_anchor == 0 {
                    matured_at <= current_l1_height
                } else {
                    matured_at > prev_l1_anchor && matured_at <= current_l1_height
                }
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            (
                a.origin.l1_block_height,
                a.origin.l1_txid,
                a.origin.l1_vout,
            )
                .cmp(&(
                    b.origin.l1_block_height,
                    b.origin.l1_txid,
                    b.origin.l1_vout,
                ))
        });
        Ok(out)
    }
}

/// Configuration for the real Bitcoin L1 Esplora + Taproot settlement connector.
#[derive(Clone)]
pub struct EsploraConfig {
    pub esplora_url: String,
    pub network: BitcoinNetwork,
    pub output_mode: L1OutputMode,
    pub chain_id: u32,
    pub vault_address: Option<String>,
    pub anchor_keypair: Option<TaprootKeypair>,
    pub anchor_fee_sats: u64,
    pub timeout_secs: u64,
    pub initial_l1_height: u64,
}

impl EsploraConfig {
    pub fn new(
        esplora_url: impl Into<String>,
        network: BitcoinNetwork,
        chain_id: u32,
    ) -> Self {
        Self {
            esplora_url: esplora_url.into(),
            network,
            output_mode: L1OutputMode::TaprootP2tr,
            chain_id,
            vault_address: None,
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
    network: BitcoinNetwork,
    output_mode: L1OutputMode,
    chain_id: u32,
    vault_address: Option<Address>,
    vault_script: Option<ScriptBuf>,
    anchor_keypair: Option<TaprootKeypair>,
    anchor_fee_sats: u64,
    cached_tip_height: AtomicU64,
    latest_anchor_txid: RwLock<Hash256>,
}

impl BitcoinEsploraSettlement {
    pub fn new(config: EsploraConfig) -> Result<Self, SettlementError> {
        if config.network == BitcoinNetwork::Mainnet && config.output_mode == L1OutputMode::Bip360P2mr
        {
            return Err(SettlementError::Taproot(
                "BIP-360 P2MR (SegWit v2) is not yet activated on Bitcoin Mainnet; use P2TR on Mainnet or P2MR on Regtest/BIP-360 forks".into(),
            ));
        }

        let vault_address = match config.vault_address {
            Some(ref addr_str) => {
                let parsed = Address::from_str(addr_str.trim()).map_err(|e| {
                    SettlementError::Taproot(format!("invalid vault address '{addr_str}': {e}"))
                })?;
                let checked = parsed
                    .require_network(config.network.to_bitcoin_network())
                    .map_err(|e| {
                        SettlementError::Taproot(format!(
                            "vault address '{addr_str}' network mismatch: {e}"
                        ))
                    })?;
                Some(checked)
            }
            None => None,
        };
        let vault_script = vault_address.as_ref().map(|a| a.script_pubkey());

        let client = esplora_client::Builder::new(&config.esplora_url)
            .timeout(Duration::from_secs(config.timeout_secs.max(1)))
            .build_blocking();

        Ok(Self {
            client,
            network: config.network,
            output_mode: config.output_mode,
            chain_id: config.chain_id,
            vault_address,
            vault_script,
            anchor_keypair: config.anchor_keypair,
            anchor_fee_sats: config.anchor_fee_sats,
            cached_tip_height: AtomicU64::new(config.initial_l1_height),
            latest_anchor_txid: RwLock::new([0u8; 32]),
        })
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

    /// Spawns a non-blocking background poller keeping `cached_tip_height` updated
    /// via `tokio::task::spawn_blocking` so `NodeActor` never blocks on HTTP I/O.
    pub fn spawn_poller(self: &Arc<Self>, interval: Duration) -> watch::Sender<bool> {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let settlement = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let s = Arc::clone(&settlement);
                let _ = tokio::task::spawn_blocking(move || s.refresh_tip_height()).await;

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
    ) -> Result<(EsploraTx, u64, Hash256), SettlementError> {
        let txid = Txid::from_byte_array(origin.l1_txid);
        let info = self
            .client
            .get_tx_info(&txid)
            .map_err(|e| SettlementError::Connector(e.to_string()))?
            .ok_or_else(|| {
                SettlementError::OriginNotFound(format!("{txid}:{}", origin.l1_vout))
            })?;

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

        if let Some(ref expected_vault_spk) = self.vault_script
            && &vout.scriptpubkey != expected_vault_spk
        {
            return Err(SettlementError::InvalidOriginOutput(format!(
                "{txid}:{} output script_pubkey does not target the configured L1 vault",
                origin.l1_vout
            )));
        }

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
        Ok((info, amount_sats, recipient_pk_hash))
    }
}

impl L1Settlement for BitcoinEsploraSettlement {
    fn current_l1_height(&self) -> u64 {
        self.cached_tip_height.load(Ordering::Relaxed)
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
    ) -> Result<u64, SettlementError> {
        let (_info, amount_sats, recipient_pk_hash) = self.fetch_and_inspect_pegin(origin)?;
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
        Ok(tip - origin.l1_block_height)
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
        let Some(ref vault_addr) = self.vault_address else {
            return Ok(Vec::new());
        };

        let utxos = self
            .client
            .get_address_utxos(vault_addr)
            .map_err(|e| SettlementError::Connector(e.to_string()))?;

        let mut observed = Vec::new();
        for utxo in utxos {
            if !utxo.status.confirmed {
                continue;
            }
            let Some(bh) = utxo.status.block_height else {
                continue;
            };
            let block_height = u64::from(bh);
            let Some(matured_at) = block_height.checked_add(MIN_L1_CONFIRMATIONS) else {
                continue;
            };
            let in_window = if prev_l1_anchor == 0 {
                matured_at <= current_l1_height
            } else {
                matured_at > prev_l1_anchor && matured_at <= current_l1_height
            };
            if !in_window {
                continue;
            }

            let Some(info) = self
                .client
                .get_tx_info(&utxo.txid)
                .map_err(|e| SettlementError::Connector(e.to_string()))?
            else {
                continue;
            };

            let Some(recipient_pk_hash) = info
                .vout
                .iter()
                .find_map(|o| parse_pegin_op_return_script(&o.scriptpubkey, self.chain_id))
            else {
                continue;
            };

            observed.push(ObservedL1PegIn {
                origin: BitcoinL1Origin {
                    l1_txid: utxo.txid.to_byte_array(),
                    l1_vout: utxo.vout,
                    l1_block_height: block_height,
                },
                amount_sats: utxo.value.to_sat(),
                recipient_pk_hash,
            });
        }

        observed.sort_by(|a, b| {
            (
                a.origin.l1_block_height,
                a.origin.l1_txid,
                a.origin.l1_vout,
            )
                .cmp(&(
                    b.origin.l1_block_height,
                    b.origin.l1_txid,
                    b.origin.l1_vout,
                ))
        });

        Ok(observed)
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
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw)
            .map_err(|e| SettlementError::Taproot(format!("invalid raw tx consensus encoding: {e}")))?;
        let txid = self
            .client
            .broadcast(&tx)
            .map_err(|e| SettlementError::Connector(e.to_string()))?;
        Ok(txid.to_byte_array())
    }
}
