use crate::domain::model::BitcoinL1Origin;
use crate::ports::settlement::{L1Settlement, SettlementError};
use std::sync::atomic::{AtomicU64, Ordering};

/// Deterministic in-memory Bitcoin L1 settlement observer (for local dev/tests).
/// Ready to be swapped for a `rust-bitcoin` + `bdk_esplora` adapter without changing `domain/`.
pub struct StaticL1Settlement {
    tip_height: AtomicU64,
}

impl StaticL1Settlement {
    pub fn new(initial_l1_height: u64) -> Self {
        Self {
            tip_height: AtomicU64::new(initial_l1_height),
        }
    }

    pub fn set_height(&self, height: u64) {
        self.tip_height.store(height, Ordering::Relaxed);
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
        Ok(current - origin.l1_block_height)
    }
}
