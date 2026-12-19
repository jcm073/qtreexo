use crate::domain::crypto::{
    AEAD_NONCE_LEN, MLDSA65_SEED_SIZE, MLKEM768_SEED_SIZE, MlDsaSecretSeed, PqKemSecretKey,
};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroize;

/// Default production Argon2id parameters (Spec v3.0): 64 MiB RAM, 3 iterations, 1 lane.
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;
pub const KEYSTORE_SALT_LEN: usize = 16;
const KEYSTORE_AAD_PREFIX: &[u8] = b"blockchain/keystore/v1";

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("Argon2id KDF error: {0}")]
    Kdf(String),
    #[error("system CSPRNG error")]
    Rng,
    #[error("keystore encryption failed")]
    Encrypt,
    #[error("keystore decryption failed (wrong password or corrupted file)")]
    Decrypt,
    #[error("invalid decrypted key material length")]
    InvalidKeyMaterial,
    #[error("keystore I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("keystore serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Encrypted on-disk local wallet keystore (`wallet.key`).
///
/// Uses Argon2id (strictly isolated in CLI adapter, NEVER in consensus) + ChaCha20-Poly1305.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedKeystore {
    pub version: u8,
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub address_hex: String,
    pub has_kem: bool,
}

#[derive(Serialize, Deserialize)]
struct PlaintextWalletMaterial {
    mldsa_seed: Vec<u8>,
    mlkem_seed: Option<Vec<u8>>,
}

impl Zeroize for PlaintextWalletMaterial {
    fn zeroize(&mut self) {
        self.mldsa_seed.zeroize();
        if let Some(ref mut k) = self.mlkem_seed {
            k.zeroize();
        }
    }
}

impl Drop for PlaintextWalletMaterial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl EncryptedKeystore {
    fn build_aad(version: u8, m_cost_kib: u32, t_cost: u32, p_cost: u32, salt: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(KEYSTORE_AAD_PREFIX.len() + 1 + 12 + salt.len());
        aad.extend_from_slice(KEYSTORE_AAD_PREFIX);
        aad.push(version);
        aad.extend_from_slice(&m_cost_kib.to_le_bytes());
        aad.extend_from_slice(&t_cost.to_le_bytes());
        aad.extend_from_slice(&p_cost.to_le_bytes());
        aad.extend_from_slice(salt);
        aad
    }

    /// Encrypts an ML-DSA-65 seed (and optional ML-KEM-768 seed) with default Argon2id parameters
    /// (64 MiB RAM, 3 iterations, 1 thread) + ChaCha20-Poly1305.
    pub fn seal(
        mldsa_seed: &MlDsaSecretSeed,
        mlkem_seed: Option<&PqKemSecretKey>,
        password: &str,
    ) -> Result<Self, KeystoreError> {
        Self::seal_with_params(
            mldsa_seed,
            mlkem_seed,
            password,
            DEFAULT_ARGON2_M_COST_KIB,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )
    }

    pub fn seal_with_params(
        mldsa_seed: &MlDsaSecretSeed,
        mlkem_seed: Option<&PqKemSecretKey>,
        password: &str,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Self, KeystoreError> {
        let mut salt = [0u8; KEYSTORE_SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| KeystoreError::Rng)?;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| KeystoreError::Rng)?;

        let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
            .map_err(|e| KeystoreError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut derived_key = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut derived_key)
            .map_err(|e| KeystoreError::Kdf(e.to_string()))?;

        let material = PlaintextWalletMaterial {
            mldsa_seed: mldsa_seed.as_bytes().to_vec(),
            mlkem_seed: mlkem_seed.map(|k| k.as_bytes().to_vec()),
        };
        let mut raw_plaintext =
            postcard::to_allocvec(&material).map_err(|_| KeystoreError::Encrypt)?;
        let aad = Self::build_aad(1, m_cost_kib, t_cost, p_cost, &salt);

        let cipher = ChaCha20Poly1305::new(&derived_key.into());
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &raw_plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| KeystoreError::Encrypt)?;

        derived_key.zeroize();
        raw_plaintext.zeroize();

        let address_hex = hex::encode(mldsa_seed.public_key().to_pubkey_hash());
        Ok(Self {
            version: 1,
            kdf: "argon2id".to_string(),
            m_cost_kib,
            t_cost,
            p_cost,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
            address_hex,
            has_kem: mlkem_seed.is_some(),
        })
    }

    /// Decrypts the keystore with `password`, returning `(MlDsaSecretSeed, Option<PqKemSecretKey>)`
    /// while zeroizing intermediate key/plaintext buffers immediately.
    pub fn open(
        &self,
        password: &str,
    ) -> Result<(MlDsaSecretSeed, Option<PqKemSecretKey>), KeystoreError> {
        let salt = hex::decode(&self.salt_hex).map_err(|_| KeystoreError::Decrypt)?;
        let nonce_vec = hex::decode(&self.nonce_hex).map_err(|_| KeystoreError::Decrypt)?;
        let nonce: [u8; AEAD_NONCE_LEN] =
            nonce_vec.try_into().map_err(|_| KeystoreError::Decrypt)?;
        let ciphertext = hex::decode(&self.ciphertext_hex).map_err(|_| KeystoreError::Decrypt)?;

        let params = Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| KeystoreError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut derived_key = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut derived_key)
            .map_err(|e| KeystoreError::Kdf(e.to_string()))?;

        let aad = Self::build_aad(
            self.version,
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            &salt,
        );
        let cipher = ChaCha20Poly1305::new(&derived_key.into());
        let mut plaintext = cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                derived_key.zeroize();
                KeystoreError::Decrypt
            })?;
        derived_key.zeroize();

        let material: PlaintextWalletMaterial = postcard::from_bytes(&plaintext).map_err(|_| {
            plaintext.zeroize();
            KeystoreError::InvalidKeyMaterial
        })?;
        plaintext.zeroize();

        if material.mldsa_seed.len() != MLDSA65_SEED_SIZE {
            return Err(KeystoreError::InvalidKeyMaterial);
        }
        let dsa = MlDsaSecretSeed::from_bytes(&material.mldsa_seed)
            .map_err(|_| KeystoreError::InvalidKeyMaterial)?;

        let kem = match material.mlkem_seed {
            Some(ref bytes) => {
                if bytes.len() != MLKEM768_SEED_SIZE {
                    return Err(KeystoreError::InvalidKeyMaterial);
                }
                Some(
                    PqKemSecretKey::from_bytes(bytes)
                        .map_err(|_| KeystoreError::InvalidKeyMaterial)?,
                )
            }
            None => None,
        };

        Ok((dsa, kem))
    }

    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), KeystoreError> {
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, KeystoreError> {
        let json = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&json)?)
    }
}
