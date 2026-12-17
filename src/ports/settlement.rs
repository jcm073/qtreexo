use crate::domain::model::BitcoinL1Origin;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SettlementError {
    #[error("Bitcoin L1 Peg-In origin not observed on L1: {0}")]
    OriginNotFound(String),
    #[error("Bitcoin L1 connector error: {0}")]
    Connector(String),
}

/// Hexagonal port abstracting Bitcoin Layer 1 observation (6-confirmation Peg-In maturity
/// and Taproot checkpoint anchoring).
pub trait L1Settlement: Send + Sync {
    /// Returns the latest observed Bitcoin L1 tip height.
    fn current_l1_height(&self) -> u64;

    /// Verifies that `origin` exists on Bitcoin L1 and returns its confirmation count.
    fn verify_pegin_confirmations(&self, origin: &BitcoinL1Origin) -> Result<u64, SettlementError>;
}
