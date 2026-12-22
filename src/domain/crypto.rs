use crate::domain::error::DomainError;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit as AeadKeyInit, Nonce as AeadNonce,
    aead::{Aead, Payload},
};
use ml_dsa::{
    EncodedVerifyingKey, KeyExport, Keypair, MlDsa65, Signature as MldsaSig, Signer, SigningKey,
    Verifier, VerifyingKey,
};
use ml_kem::{
    DecapsulationKey, EncapsulationKey, MlKem768,
    kem::{Decapsulate, KeyExport as KemKeyExport, TryKeyInit as KemTryKeyInit},
};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MLDSA65_PK_SIZE: usize = 1952;
pub const MLDSA65_SIG_SIZE: usize = 3309;
pub const MLDSA65_SEED_SIZE: usize = 32;

pub const MLKEM768_SEED_SIZE: usize = 64;
pub const AEAD_NONCE_LEN: usize = 12;

pub type Hash256 = [u8; 32];

// Native BLAKE3 derive_key domain contexts (collision-free across protocol surfaces).
const CTX_ADDRESS: &str = "blockchain v1 address-pubkey-hash";
const CTX_TX_ID: &str = "blockchain v1 transaction-id";
const CTX_WTX_ID: &str = "blockchain v1 witness-transaction-id";
const CTX_TX_SIGHASH: &str = "blockchain v1 transaction-sighash";
const CTX_TX_MAST_SIGHASH: &str = "blockchain v1 transaction-mast-sighash";
const CTX_UTREEXO_LEAF: &str = "blockchain v1 utreexo-leaf";
// v2: the header carries `chain_id` and every BFT digest is chain-scoped, so a vote (notably
// a nil vote, otherwise identical on every network) signed on one chain is invalid on another.
// v3: the header and every BFT digest also commit to the signing committee (`committee_hash`),
// so a vote cannot be replayed under another committee epoch either.
// v4: the header also commits to the vault update (`vault_update_hash`).
const CTX_BLOCK_HEADER: &str = "blockchain v4 block-header";
const CTX_BLOCK_VOTE: &str = "blockchain v2 bft-block-vote";
const CTX_BFT_PROPOSAL: &str = "blockchain v3 bft-proposal";
const CTX_BFT_PREVOTE: &str = "blockchain v3 bft-prevote";
const CTX_BFT_PRECOMMIT_NIL: &str = "blockchain v3 bft-precommit-nil";
const CTX_COMMITTEE_EPOCH: &str = "blockchain v3 committee-epoch";
const CTX_GENESIS: &str = "blockchain v3 genesis";
const CTX_COMMITTEE_UPDATE: &str = "blockchain v3 committee-update";
const CTX_COMMITTEE_UPDATE_BODY: &str = "blockchain v3 committee-update-body";
const CTX_COMMITTEE_APPROVAL: &str = "blockchain v3 committee-approval";
const CTX_COMMITTEE_POSSESSION: &str = "blockchain v3 committee-possession";
const CTX_VAULT_DESCRIPTOR: &str = "blockchain v1 vault-descriptor";
const CTX_VAULT_STATE: &str = "blockchain v1 vault-state";
const CTX_VAULT_UPDATE: &str = "blockchain v1 vault-update";
const CTX_VAULT_UPDATE_BODY: &str = "blockchain v1 vault-update-body";
const CTX_VAULT_APPROVAL: &str = "blockchain v1 vault-approval";
const CTX_VAULT_CONSENT: &str = "blockchain v1 vault-current-consent";
const CTX_VAULT_POSSESSION: &str = "blockchain v1 vault-possession";
const CTX_MERKLE_LEAF: &str = "blockchain v1 merkle-leaf";
const CTX_MERKLE_NODE: &str = "blockchain v1 merkle-node";
const CTX_UTREEXO_STUMP: &str = "blockchain v1 utreexo-stump";
const CTX_COMPACT_SHORT_ID: &str = "blockchain v1 compact-block-short-txid";
const CTX_MLKEM_ENVELOPE: &str = "blockchain v1 ml-kem-768 chacha20poly1305 envelope";
const CTX_PEGOUT_BURN: &str = "blockchain v1 pegout-burn-address";
const CTX_PEGOUT_RECEIPT: &str = "blockchain v1 pegout-receipt";
const CTX_L1_ANCHOR_COMMITMENT: &str = "blockchain v1 l1-taproot-anchor";
const CTX_MAST_LEAF: &str = "blockchain v1 mast-leaf";
const CTX_MAST_BRANCH: &str = "blockchain v1 mast-branch";
const CTX_MAST_OUTPUT: &str = "blockchain v1 mast-p2mr-output";
const CTX_ANCHORING_AMENDMENT: &str = "blockchain v1 anchoring-amendment";

/// Native `blake3::derive_key` domain-separated hashing helpers.
pub mod hash {
    use super::*;

    #[inline]
    pub fn address(pk_bytes: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_ADDRESS, pk_bytes)
    }

    #[inline]
    pub fn tx_id(canonical_body: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_TX_ID, canonical_body)
    }

    #[inline]
    pub fn wtx_id(data: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_WTX_ID, data)
    }

    #[inline]
    pub fn tx_sighash(sighash_material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_TX_SIGHASH, sighash_material)
    }

    #[inline]
    pub fn tx_mast_sighash(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_TX_MAST_SIGHASH, material)
    }

    #[inline]
    pub fn utreexo_leaf(leaf_bytes: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_UTREEXO_LEAF, leaf_bytes)
    }

    #[inline]
    pub fn block_header(header_bytes: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_BLOCK_HEADER, header_bytes)
    }

    #[inline]
    pub fn block_vote(header_hash: &Hash256) -> Hash256 {
        blake3::derive_key(CTX_BLOCK_VOTE, header_hash)
    }

    /// Common `chain_id || committee_hash || height || round` prefix of every BFT digest.
    #[inline]
    fn bft_prefix(
        buf: &mut [u8],
        chain_id: u32,
        committee_hash: &Hash256,
        height: u64,
        round: u32,
    ) -> usize {
        buf[0..4].copy_from_slice(&chain_id.to_le_bytes());
        buf[4..36].copy_from_slice(committee_hash);
        buf[36..44].copy_from_slice(&height.to_le_bytes());
        buf[44..48].copy_from_slice(&round.to_le_bytes());
        48
    }

    #[inline]
    pub fn bft_proposal(
        chain_id: u32,
        committee_hash: &Hash256,
        height: u64,
        round: u32,
        block_hash: &Hash256,
        valid_round: Option<u32>,
    ) -> Hash256 {
        let mut buf = [0u8; 48 + 32 + 1 + 4];
        let o = bft_prefix(&mut buf, chain_id, committee_hash, height, round);
        buf[o..o + 32].copy_from_slice(block_hash);
        if let Some(vr) = valid_round {
            buf[o + 32] = 1;
            buf[o + 33..o + 37].copy_from_slice(&vr.to_le_bytes());
        }
        blake3::derive_key(CTX_BFT_PROPOSAL, &buf)
    }

    #[inline]
    pub fn bft_prevote(
        chain_id: u32,
        committee_hash: &Hash256,
        height: u64,
        round: u32,
        block_hash: Option<&Hash256>,
    ) -> Hash256 {
        let mut buf = [0u8; 48 + 1 + 32];
        let o = bft_prefix(&mut buf, chain_id, committee_hash, height, round);
        if let Some(bh) = block_hash {
            buf[o] = 1;
            buf[o + 1..o + 33].copy_from_slice(bh);
        }
        blake3::derive_key(CTX_BFT_PREVOTE, &buf)
    }

    #[inline]
    pub fn bft_precommit_nil(
        chain_id: u32,
        committee_hash: &Hash256,
        height: u64,
        round: u32,
    ) -> Hash256 {
        let mut buf = [0u8; 48];
        bft_prefix(&mut buf, chain_id, committee_hash, height, round);
        blake3::derive_key(CTX_BFT_PRECOMMIT_NIL, &buf)
    }

    /// Identity of a committee epoch (`material` = canonical epoch encoding with chain id).
    #[inline]
    pub fn committee_epoch(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_COMMITTEE_EPOCH, material)
    }

    /// Identity of a network genesis (`material` = canonical postcard encoding).
    #[inline]
    pub fn genesis(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_GENESIS, material)
    }

    /// Commitment to a full committee update (`BlockHeader::committee_update_hash`).
    #[inline]
    pub fn committee_update(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_COMMITTEE_UPDATE, material)
    }

    #[inline]
    pub fn committee_update_body(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_COMMITTEE_UPDATE_BODY, material)
    }

    #[inline]
    pub fn committee_approval(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_COMMITTEE_APPROVAL, material)
    }

    #[inline]
    pub fn committee_possession(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_COMMITTEE_POSSESSION, material)
    }

    /// Identity of a Peg-In vault descriptor (`vault_id`).
    #[inline]
    pub fn vault_descriptor(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_VAULT_DESCRIPTOR, material)
    }

    /// State of the vault schedule that a vault update builds on (`vault_set_hash`).
    #[inline]
    pub fn vault_state(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_VAULT_STATE, material)
    }

    /// Commitment to a full vault update (`BlockHeader::vault_update_hash`).
    #[inline]
    pub fn vault_update(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_VAULT_UPDATE, material)
    }

    #[inline]
    pub fn vault_update_body(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_VAULT_UPDATE_BODY, material)
    }

    #[inline]
    pub fn vault_approval(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_VAULT_APPROVAL, material)
    }

    #[inline]
    pub fn vault_consent(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_VAULT_CONSENT, material)
    }

    #[inline]
    pub fn vault_possession(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_VAULT_POSSESSION, material)
    }

    /// Identity of a release amendment of the anchoring rules (R7b, `GET /anchoring`).
    #[inline]
    pub fn anchoring_amendment(material: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_ANCHORING_AMENDMENT, material)
    }

    #[inline]
    pub fn merkle_leaf(wtxid: &Hash256) -> Hash256 {
        blake3::derive_key(CTX_MERKLE_LEAF, wtxid)
    }

    #[inline]
    pub fn merkle_node(left: &Hash256, right: &Hash256) -> Hash256 {
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(left);
        combined[32..].copy_from_slice(right);
        blake3::derive_key(CTX_MERKLE_NODE, &combined)
    }

    #[inline]
    pub fn utreexo_stump(stump_bytes: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_UTREEXO_STUMP, stump_bytes)
    }

    #[inline]
    pub fn compact_short_id(header_hash: &Hash256, wtxid: &Hash256) -> [u8; 8] {
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(header_hash);
        combined[32..].copy_from_slice(wtxid);
        let full = blake3::derive_key(CTX_COMPACT_SHORT_ID, &combined);
        let mut short = [0u8; 8];
        short.copy_from_slice(&full[..8]);
        short
    }

    #[inline]
    pub fn raw(data: &[u8]) -> Hash256 {
        blake3::hash(data).into()
    }

    #[inline]
    pub fn pegout_burn(l1_script_pubkey: &[u8], forced_exit: bool) -> Hash256 {
        let mut buf = Vec::with_capacity(1 + l1_script_pubkey.len());
        buf.push(u8::from(forced_exit));
        buf.extend_from_slice(l1_script_pubkey);
        blake3::derive_key(CTX_PEGOUT_BURN, &buf)
    }

    #[inline]
    pub fn pegout_receipt(data: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_PEGOUT_RECEIPT, data)
    }

    #[inline]
    pub fn l1_anchor_commitment(data: &[u8]) -> Hash256 {
        blake3::derive_key(CTX_L1_ANCHOR_COMMITMENT, data)
    }

    #[inline]
    pub fn mast_leaf(leaf_version: u8, script_bytes: &[u8]) -> Hash256 {
        let mut buf = Vec::with_capacity(1 + script_bytes.len());
        buf.push(leaf_version);
        buf.extend_from_slice(script_bytes);
        blake3::derive_key(CTX_MAST_LEAF, &buf)
    }

    /// Commutative lexicographical branch hash mirroring BIP-341 / BIP-360 `TapBranch`.
    #[inline]
    pub fn mast_branch(a: &Hash256, b: &Hash256) -> Hash256 {
        let mut combined = [0u8; 64];
        if a <= b {
            combined[..32].copy_from_slice(a);
            combined[32..].copy_from_slice(b);
        } else {
            combined[..32].copy_from_slice(b);
            combined[32..].copy_from_slice(a);
        }
        blake3::derive_key(CTX_MAST_BRANCH, &combined)
    }

    #[inline]
    pub fn mast_p2mr_output(merkle_root: &Hash256) -> Hash256 {
        blake3::derive_key(CTX_MAST_OUTPUT, merkle_root)
    }
}

/// Fixed-size ML-DSA-65 (FIPS 204) verifying public key (1,952 bytes, zero heap allocation).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsaPublicKey(#[serde(with = "serde_bytes_array")] pub [u8; MLDSA65_PK_SIZE]);

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaPublicKey({}..)", hex::encode(&self.0[..8]))
    }
}

impl MlDsaPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        let arr: [u8; MLDSA65_PK_SIZE] =
            bytes
                .try_into()
                .map_err(|_| DomainError::InvalidPublicKeyLength {
                    expected: MLDSA65_PK_SIZE,
                    actual: bytes.len(),
                })?;
        // Validate encoding immediately to catch malformed keys early.
        let _ = EncodedVerifyingKey::<MlDsa65>::try_from(arr.as_slice())
            .map_err(|_| DomainError::MalformedPublicKey)?;
        Ok(Self(arr))
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_PK_SIZE] {
        &self.0
    }

    /// Domain-separated BLAKE3 address hash commitment.
    #[inline]
    pub fn to_pubkey_hash(&self) -> Hash256 {
        hash::address(&self.0)
    }

    /// Verifies an ML-DSA-65 signature over `digest`.
    pub fn verify(&self, digest: &Hash256, signature: &MlDsaSignature) -> Result<(), DomainError> {
        let encoded_vk = EncodedVerifyingKey::<MlDsa65>::try_from(self.0.as_slice())
            .map_err(|_| DomainError::MalformedPublicKey)?;
        let vk = VerifyingKey::<MlDsa65>::decode(&encoded_vk);
        let sig = MldsaSig::<MlDsa65>::try_from(signature.0.as_slice())
            .map_err(|_| DomainError::MalformedSignature)?;
        vk.verify(digest, &sig)
            .map_err(|_| DomainError::SignatureVerificationFailed {
                tx_index: 0,
                in_index: 0,
            })
    }
}

/// Fixed-size ML-DSA-65 (FIPS 204) signature (3,309 bytes, zero heap allocation).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsaSignature(#[serde(with = "serde_bytes_array")] pub [u8; MLDSA65_SIG_SIZE]);

impl fmt::Debug for MlDsaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaSignature({}..)", hex::encode(&self.0[..8]))
    }
}

impl MlDsaSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        let arr: [u8; MLDSA65_SIG_SIZE] =
            bytes
                .try_into()
                .map_err(|_| DomainError::InvalidSignatureLength {
                    expected: MLDSA65_SIG_SIZE,
                    actual: bytes.len(),
                })?;
        Ok(Self(arr))
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_SIG_SIZE] {
        &self.0
    }
}

/// 32-byte ML-DSA-65 secret seed (automatically zeroized on drop, redacted in Debug logs).
#[derive(Clone)]
pub struct MlDsaSecretSeed {
    seed: [u8; MLDSA65_SEED_SIZE],
}

impl Zeroize for MlDsaSecretSeed {
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

impl Drop for MlDsaSecretSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsaSecretSeed {}

impl fmt::Debug for MlDsaSecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsaSecretSeed([REDACTED])")
    }
}

impl MlDsaSecretSeed {
    /// Generates a fresh ML-DSA-65 keypair using the OS CSPRNG (`getrandom`).
    pub fn generate() -> Result<(Self, MlDsaPublicKey), DomainError> {
        let mut seed = [0u8; MLDSA65_SEED_SIZE];
        getrandom::fill(&mut seed).map_err(|_| DomainError::RngError)?;
        let secret = Self { seed };
        let pk = secret.public_key();
        Ok((secret, pk))
    }

    /// Constructs a secret seed from an exact 32-byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        let seed: [u8; MLDSA65_SEED_SIZE] =
            bytes
                .try_into()
                .map_err(|_| DomainError::InvalidSeedLength {
                    expected: MLDSA65_SEED_SIZE,
                    actual: bytes.len(),
                })?;
        Ok(Self { seed })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_SEED_SIZE] {
        &self.seed
    }

    /// Derives the corresponding ML-DSA-65 public key.
    pub fn public_key(&self) -> MlDsaPublicKey {
        let sk = SigningKey::<MlDsa65>::new(&self.seed.into());
        let vk_bytes = sk.verifying_key().to_bytes();
        let mut arr = [0u8; MLDSA65_PK_SIZE];
        arr.copy_from_slice(vk_bytes.as_slice());
        MlDsaPublicKey(arr)
    }

    /// Produces an ML-DSA-65 signature over a 32-byte digest.
    pub fn sign(&self, digest: &Hash256) -> MlDsaSignature {
        let sk = SigningKey::<MlDsa65>::new(&self.seed.into());
        let sig = sk.sign(digest);
        let encoded = sig.encode();
        let mut arr = [0u8; MLDSA65_SIG_SIZE];
        arr.copy_from_slice(encoded.as_slice());
        MlDsaSignature(arr)
    }
}

// ============================================================================
// ML-KEM-768 (FIPS 203) + BLAKE3-KDF + ChaCha20-Poly1305 (RFC 8439)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKemPublicKey(pub Vec<u8>);

#[derive(Clone)]
pub struct PqKemSecretKey {
    seed: [u8; MLKEM768_SEED_SIZE],
}

impl Zeroize for PqKemSecretKey {
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

impl Drop for PqKemSecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PqKemSecretKey {}

impl fmt::Debug for PqKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqKemSecretKey([REDACTED])")
    }
}

impl PqKemSecretKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        let seed: [u8; MLKEM768_SEED_SIZE] =
            bytes
                .try_into()
                .map_err(|_| DomainError::InvalidKemSeedLength {
                    expected: MLKEM768_SEED_SIZE,
                    actual: bytes.len(),
                })?;
        Ok(Self { seed })
    }

    pub fn as_bytes(&self) -> &[u8; MLKEM768_SEED_SIZE] {
        &self.seed
    }

    pub fn generate() -> Result<(Self, PqKemPublicKey), DomainError> {
        let mut seed = [0u8; MLKEM768_SEED_SIZE];
        getrandom::fill(&mut seed).map_err(|_| DomainError::RngError)?;
        let secret = Self { seed };
        let pk = secret.public_key();
        Ok((secret, pk))
    }

    pub fn public_key(&self) -> PqKemPublicKey {
        let dk = DecapsulationKey::<MlKem768>::from_seed(self.seed.into());
        let ek_bytes = KemKeyExport::to_bytes(dk.encapsulation_key()).to_vec();
        PqKemPublicKey(ek_bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKemCiphertext(pub Vec<u8>);

#[derive(Clone, PartialEq, Eq)]
pub struct PqSharedSecret(pub [u8; 32]);

impl Zeroize for PqSharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for PqSharedSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PqSharedSecret {}

impl fmt::Debug for PqSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqSharedSecret([REDACTED])")
    }
}

/// Post-quantum authenticated encrypted envelope:
/// ML-KEM-768 key encapsulation + BLAKE3-KDF (256-bit) + ChaCha20-Poly1305 (RFC 8439).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSealedEnvelope {
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; AEAD_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

pub struct PqKem;

impl PqKem {
    pub fn encapsulate(ek_bytes: &[u8]) -> Result<(PqKemCiphertext, PqSharedSecret), DomainError> {
        let ek = EncapsulationKey::<MlKem768>::new_from_slice(ek_bytes)
            .map_err(|_| DomainError::InvalidKemPublicKey)?;
        let mut m_bytes = [0u8; 32];
        getrandom::fill(&mut m_bytes).map_err(|_| DomainError::RngError)?;
        let m: ml_kem::B32 = m_bytes.into();
        m_bytes.zeroize();

        let (ct, ss) = ek.encapsulate_deterministic(&m);
        let mut shared = [0u8; 32];
        shared.copy_from_slice(ss.as_slice());
        Ok((
            PqKemCiphertext(ct.as_slice().to_vec()),
            PqSharedSecret(shared),
        ))
    }

    pub fn decapsulate(
        dk_secret: &PqKemSecretKey,
        ct: &PqKemCiphertext,
    ) -> Result<PqSharedSecret, DomainError> {
        let dk = DecapsulationKey::<MlKem768>::from_seed(dk_secret.seed.into());
        let ct_arr: ml_kem::ml_kem_768::Ciphertext =
            ct.0.as_slice()
                .try_into()
                .map_err(|_| DomainError::InvalidKemCiphertext)?;
        let ss = dk.decapsulate(&ct_arr);
        let mut shared = [0u8; 32];
        shared.copy_from_slice(ss.as_slice());
        Ok(PqSharedSecret(shared))
    }

    fn derive_envelope_key(
        shared: &PqSharedSecret,
        kem_ciphertext: &[u8],
        nonce: &[u8; AEAD_NONCE_LEN],
    ) -> [u8; 32] {
        let mut material = Vec::with_capacity(32 + kem_ciphertext.len() + AEAD_NONCE_LEN);
        material.extend_from_slice(&shared.0);
        material.extend_from_slice(kem_ciphertext);
        material.extend_from_slice(nonce);
        let key = blake3::derive_key(CTX_MLKEM_ENVELOPE, &material);
        material.zeroize();
        key
    }

    pub fn seal_envelope(
        recipient_ek: &PqKemPublicKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<PqSealedEnvelope, DomainError> {
        let (kem_ct, shared) = Self::encapsulate(&recipient_ek.0)?;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| DomainError::RngError)?;

        let mut aead_key = Self::derive_envelope_key(&shared, &kem_ct.0, &nonce);
        let cipher = ChaCha20Poly1305::new(&aead_key.into());
        let ciphertext = cipher
            .encrypt(
                &AeadNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| DomainError::EncryptionFailed)?;
        aead_key.zeroize();

        Ok(PqSealedEnvelope {
            kem_ciphertext: kem_ct.0,
            nonce,
            ciphertext,
        })
    }

    pub fn open_envelope(
        recipient_dk: &PqKemSecretKey,
        aad: &[u8],
        envelope: &PqSealedEnvelope,
    ) -> Result<Vec<u8>, DomainError> {
        let kem_ct = PqKemCiphertext(envelope.kem_ciphertext.clone());
        let shared = Self::decapsulate(recipient_dk, &kem_ct)?;

        let mut aead_key =
            Self::derive_envelope_key(&shared, &envelope.kem_ciphertext, &envelope.nonce);
        let cipher = ChaCha20Poly1305::new(&aead_key.into());
        let plaintext = cipher
            .decrypt(
                &AeadNonce::from(envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad,
                },
            )
            .map_err(|_| DomainError::DecryptionFailed)?;
        aead_key.zeroize();

        Ok(plaintext)
    }
}

/// Serde helper for large fixed-size byte arrays (`[u8; 1952]`, `[u8; 3309]`):
/// - Binary formats (`postcard`): compact raw byte slice (zero extra allocation on serialize).
/// - Human-readable formats (`serde_json`): lowercase hex string.
mod serde_bytes_array {
    use serde::{Deserializer, Serializer, de::Error};
    use std::fmt;

    pub fn serialize<S, const N: usize>(data: &[u8; N], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(data))
        } else {
            serializer.serialize_bytes(data)
        }
    }

    pub fn deserialize<'de, D, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FixedBytesVisitor<const N: usize>;

        impl<'de, const N: usize> serde::de::Visitor<'de> for FixedBytesVisitor<N> {
            type Value = [u8; N];

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "exactly {N} bytes or {}-char hex string", N * 2)
            }

            fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::custom(format!("expected {N} bytes, got {}", v.len())))
            }

            fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
                let decoded = hex::decode(v).map_err(E::custom)?;
                decoded
                    .as_slice()
                    .try_into()
                    .map_err(|_| E::custom(format!("expected {N} bytes, got {}", decoded.len())))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut arr = [0u8; N];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::invalid_length(i, &self))?;
                }
                Ok(arr)
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(FixedBytesVisitor::<N>)
        } else {
            deserializer.deserialize_bytes(FixedBytesVisitor::<N>)
        }
    }
}
