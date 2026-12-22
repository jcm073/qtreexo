use crate::domain::model::OutPoint;
use thiserror::Error;

/// Unified, pure domain error covering post-quantum cryptography, transaction validity,
/// BFT committee quorum, L1 Peg-In maturity, and stateless Utreexo state transitions.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    // --- Post-Quantum Cryptography ---
    #[error("invalid ML-DSA-65 public key length: expected {expected} bytes, got {actual}")]
    InvalidPublicKeyLength { expected: usize, actual: usize },
    #[error("malformed ML-DSA-65 public key")]
    MalformedPublicKey,
    #[error("invalid ML-DSA-65 signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("malformed ML-DSA-65 signature")]
    MalformedSignature,
    #[error("invalid ML-DSA-65 seed length: expected {expected} bytes, got {actual}")]
    InvalidSeedLength { expected: usize, actual: usize },
    #[error("invalid ML-KEM-768 seed length: expected {expected} bytes, got {actual}")]
    InvalidKemSeedLength { expected: usize, actual: usize },
    #[error("invalid ML-KEM-768 encapsulation key")]
    InvalidKemPublicKey,
    #[error("invalid ML-KEM-768 ciphertext")]
    InvalidKemCiphertext,
    #[error("system CSPRNG failure")]
    RngError,
    #[error("AEAD encryption failed")]
    EncryptionFailed,
    #[error("AEAD decryption/authentication failed")]
    DecryptionFailed,

    // --- Transaction & Protocol Validation ---
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid chain_id: expected {expected:#x}, got {actual:#x}")]
    InvalidChainId { expected: u32, actual: u32 },
    #[error("block contains {actual} transactions, exceeding limit {max}")]
    TooManyTransactionsInBlock { actual: usize, max: usize },
    #[error("transaction {tx_index} contains {actual} inputs, exceeding limit {max}")]
    TooManyInputsInTx {
        tx_index: usize,
        actual: usize,
        max: usize,
    },
    #[error("transaction {tx_index} contains {actual} outputs, exceeding limit {max}")]
    TooManyOutputsInTx {
        tx_index: usize,
        actual: usize,
        max: usize,
    },
    #[error("block contains {actual} total inputs, exceeding CPU verification budget {max}")]
    TooManyInputsInBlock { actual: usize, max: usize },
    #[error(
        "block requires {actual} ML-DSA-65 signature verifications, exceeding CPU budget {max}"
    )]
    TooManySignaturesInBlock { actual: usize, max: usize },
    #[error("transaction {tx_index} must contain at least one input")]
    EmptyInputs { tx_index: usize },
    #[error("transaction {tx_index} must contain at least one output")]
    EmptyOutputs { tx_index: usize },
    #[error("witness count ({witnesses}) does not match input count ({inputs}) in tx {tx_index}")]
    WitnessCountMismatch {
        tx_index: usize,
        inputs: usize,
        witnesses: usize,
    },
    #[error("zero amount is not allowed in tx {tx_index} output {out_index}")]
    ZeroAmountNotAllowed { tx_index: usize, out_index: usize },
    #[error("standard transaction {tx_index} cannot mint Bitcoin L1 Peg-In outputs")]
    UnauthorizedPegInMint { tx_index: usize },
    #[error("invalid Bitcoin L1 Peg-Out output in tx {tx_index} output {out_index}: {reason}")]
    InvalidPegOutOutput {
        tx_index: usize,
        out_index: usize,
        reason: &'static str,
    },
    #[error(
        "Peg-Out output amount {value} sats in tx {tx_index} output {out_index} is below dust minimum {minimum} sats"
    )]
    PegOutBelowMinimum {
        tx_index: usize,
        out_index: usize,
        value: u64,
        minimum: u64,
    },
    #[error(
        "L1 Peg-In output in tx {tx_index} has only {confirmations} confirmations (minimum required: {required})"
    )]
    InsufficientL1Confirmations {
        tx_index: usize,
        confirmations: u64,
        required: u64,
    },
    #[error(
        "stale or replayed L1 Peg-In in tx {tx_index}: matured at L1 height {matured_at}, already covered by previous L1 anchor {prev_anchor}"
    )]
    StaleOrReplayedPegInOrigin {
        tx_index: usize,
        matured_at: u64,
        prev_anchor: u64,
    },
    #[error("block L1 anchor height {actual} regressed below previous anchor {previous}")]
    L1AnchorHeightRegression { previous: u64, actual: u64 },
    #[error("block claims future L1 anchor height {claimed} beyond observed L1 tip {observed}")]
    FutureL1AnchorHeight { claimed: u64, observed: u64 },
    #[error("duplicate Bitcoin L1 Peg-In origin ({l1_txid}:{l1_vout}) in block")]
    DuplicatePegInOrigin { l1_txid: String, l1_vout: u32 },
    #[error("cannot sign coinbase or peg-in transaction")]
    CannotSignMintTransaction,
    #[error("input index {index} out of bounds (total inputs: {len})")]
    InputIndexOutOfBounds { index: usize, len: usize },
    #[error("public key does not match recipient_pk_hash in tx {tx_index} input {in_index}")]
    PublicKeyHashMismatch { tx_index: usize, in_index: usize },
    #[error("ML-DSA-65 signature verification failed in tx {tx_index} input {in_index}")]
    SignatureVerificationFailed { tx_index: usize, in_index: usize },
    #[error("duplicate transaction id in block at tx index {tx_index}")]
    DuplicateTxId { tx_index: usize },
    #[error("double spend detected for outpoint {0:?}")]
    DoubleSpend(OutPoint),
    #[error("UTXO not found for outpoint {0:?}")]
    UtxoNotFound(OutPoint),
    #[error("unused or extraneous spent UTXO provided for stateless validation: {0:?}")]
    ExtraneousSpentUtxo(OutPoint),
    #[error("arithmetic overflow while summing transaction values")]
    ArithmeticOverflow,
    #[error("insufficient input value in tx {tx_index}: inputs {total_in} < outputs {total_out}")]
    InsufficientFunds {
        tx_index: usize,
        total_in: u64,
        total_out: u64,
    },
    #[error("invalid coinbase transaction at tx index {tx_index}: {reason}")]
    InvalidCoinbase {
        tx_index: usize,
        reason: &'static str,
    },
    #[error("coinbase output sum {actual} exceeds subsidy + fees {max}")]
    CoinbaseExceedsAllowed { actual: u64, max: u64 },

    // --- BFT Committee Quorum ---
    #[error("invalid committee update: {0}")]
    InvalidCommitteeUpdate(&'static str),
    #[error("committee update keeps {remaining} members, below the new quorum {new_quorum}")]
    CommitteeContinuityViolation { remaining: usize, new_quorum: usize },
    #[error("committee update makes {changes} member changes, above the network limit {max}")]
    TooManyCommitteeChanges { changes: usize, max: usize },
    #[error("invalid possession proof for new member {0}")]
    InvalidPossessionProof(u16),
    #[error("block committee_update_hash does not match its committee update")]
    CommitteeUpdateHashMismatch,
    #[error("invalid vault descriptor: {0}")]
    InvalidVaultDescriptor(&'static str),
    #[error("invalid vault update: {0}")]
    InvalidVaultUpdate(&'static str),
    #[error("block vault_update_hash does not match its vault update")]
    VaultUpdateHashMismatch,
    #[error("Peg-In at L1 height {l1_height} pays no vault accepting deposits at that height")]
    PegInVaultNotAccepted { l1_height: u64 },
    #[error(
        "block {} at height {height} contradicts the L1 anchor/checkpoint {}",
        hex::encode(.actual),
        hex::encode(.anchored)
    )]
    AnchorConflict {
        height: u64,
        anchored: [u8; 32],
        actual: [u8; 32],
    },
    #[error("insufficient spendable balance: available {available}, needed {needed}")]
    InsufficientBalance { available: u64, needed: u64 },
    #[error("epoch chain has {steps} steps, above the limit {max}")]
    EpochChainTooLong { steps: usize, max: usize },
    #[error("invalid genesis: {0}")]
    InvalidGenesis(&'static str),
    #[error("invalid anchoring amendment: {0}")]
    InvalidAnchoringAmendment(&'static str),
    #[error("invalid BFT committee configuration: {0}")]
    InvalidCommitteeConfig(&'static str),
    #[error("block carries {actual} committee votes, more than the quorum {max}")]
    ExcessCommitteeVotes { actual: usize, max: usize },
    #[error("block committee_hash {actual} does not match the committee in force {expected}")]
    CommitteeHashMismatch { expected: String, actual: String },
    #[error("insufficient BFT quorum: got {actual} valid votes, required {required}")]
    InsufficientQuorum { actual: usize, required: usize },
    #[error("validator index {index} out of bounds for committee of size {committee_size}")]
    InvalidValidatorIndex { index: u16, committee_size: usize },
    #[error("duplicate vote from validator index {0}")]
    DuplicateValidatorVote(u16),
    #[error("invalid ML-DSA-65 block vote signature from validator index {0}")]
    InvalidValidatorSignature(u16),

    // --- Block Header & Utreexo ---
    #[error("invalid block height: expected {expected}, got {actual}")]
    InvalidHeight { expected: u64, actual: u64 },
    #[error("invalid previous block hash: expected {expected}, got {actual}")]
    InvalidPrevBlockHash { expected: String, actual: String },
    #[error("block timestamp {actual} is earlier than previous tip timestamp {previous}")]
    TimestampRegression { previous: u64, actual: u64 },
    #[error("merkle root mismatch: expected {expected}, got {actual}")]
    MerkleRootMismatch { expected: String, actual: String },
    #[error("invalid Merkle inclusion proof")]
    InvalidMerkleProof,
    #[error("invalid Peg-Out burn proof: {0}")]
    InvalidPegOutProof(&'static str),
    #[error("utreexo root hash mismatch: expected {expected}, got {actual}")]
    UtreexoRootMismatch { expected: String, actual: String },
    #[error("invalid Utreexo inclusion proof or accumulator update failed: {0}")]
    InvalidUtreexoProof(String),
    #[error("invalid MAST P2MR control block: {0}")]
    InvalidMastControlBlock(&'static str),
    #[error("MAST P2MR script commitment mismatch in tx {tx_index} input {in_index}")]
    MastCommitmentMismatch { tx_index: usize, in_index: usize },
    #[error("MAST Tapscript execution failed in tx {tx_index} input {in_index}: {reason}")]
    MastScriptError {
        tx_index: usize,
        in_index: usize,
        reason: &'static str,
    },
    #[error(
        "MAST timelock not satisfied in tx {tx_index} input {in_index}: required height {required}, actual {actual}"
    )]
    TimelockNotSatisfied {
        tx_index: usize,
        in_index: usize,
        required: u64,
        actual: u64,
    },
    #[error("MAST hashlock preimage mismatch in tx {tx_index} input {in_index}")]
    HashLockMismatch { tx_index: usize, in_index: usize },
    #[error("deterministic serialization error (postcard): {0}")]
    SerializationError(String),
}

impl From<postcard::Error> for DomainError {
    fn from(err: postcard::Error) -> Self {
        Self::SerializationError(err.to_string())
    }
}
