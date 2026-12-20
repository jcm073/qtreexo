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
/// On-disk format version. v2 authenticates every metadata field (KDF name and parameters,
/// salt, address and `has_kem`); v1 files are not readable and must be regenerated with `keygen`.
pub const KEYSTORE_VERSION: u8 = 2;
pub const KEYSTORE_KDF: &str = "argon2id";
const KEYSTORE_AAD_PREFIX: &[u8] = b"qtreexo/keystore/v2";

/// Accepted Argon2id parameter range, enforced on both `seal` and `open`. The floor is the
/// OWASP Argon2id minimum (19 MiB, t = 2); the ceilings stop a tampered file from making
/// `open` allocate unbounded memory or spin for minutes before the AEAD check can fail.
pub const MIN_ARGON2_M_COST_KIB: u32 = 19_456;
pub const MAX_ARGON2_M_COST_KIB: u32 = 1_048_576;
pub const MIN_ARGON2_T_COST: u32 = 2;
pub const MAX_ARGON2_T_COST: u32 = 16;
pub const MIN_ARGON2_P_COST: u32 = 1;
pub const MAX_ARGON2_P_COST: u32 = 8;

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
    #[error(
        "unsupported keystore version {0} (expected {KEYSTORE_VERSION}); regenerate it with `keygen`"
    )]
    UnsupportedVersion(u8),
    #[error("unsupported keystore KDF '{0}' (expected '{KEYSTORE_KDF}')")]
    UnsupportedKdf(String),
    #[error(
        "Argon2id parameters out of range (m_cost_kib {m_cost_kib}, t_cost {t_cost}, p_cost {p_cost})"
    )]
    KdfParamsOutOfRange {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
    #[error("keystore metadata does not match the decrypted key (address or has_kem tampered)")]
    MetadataMismatch,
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
    /// Authenticated data binding every plaintext metadata field to the ciphertext, so editing
    /// any of them (parameter downgrade, swapped address, flipped `has_kem`) fails decryption.
    #[allow(clippy::too_many_arguments)]
    fn build_aad(
        version: u8,
        kdf: &str,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        salt: &[u8],
        address: &[u8],
        has_kem: bool,
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            KEYSTORE_AAD_PREFIX.len()
                + 1
                + 2
                + kdf.len()
                + 12
                + 2
                + salt.len()
                + 2
                + address.len()
                + 1,
        );
        // Variable-length fields are length-prefixed so field boundaries cannot shift.
        let push_field = |aad: &mut Vec<u8>, field: &[u8]| {
            aad.extend_from_slice(&(field.len() as u16).to_le_bytes());
            aad.extend_from_slice(field);
        };
        aad.extend_from_slice(KEYSTORE_AAD_PREFIX);
        aad.push(version);
        push_field(&mut aad, kdf.as_bytes());
        aad.extend_from_slice(&m_cost_kib.to_le_bytes());
        aad.extend_from_slice(&t_cost.to_le_bytes());
        aad.extend_from_slice(&p_cost.to_le_bytes());
        push_field(&mut aad, salt);
        push_field(&mut aad, address);
        aad.push(u8::from(has_kem));
        aad
    }

    fn check_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), KeystoreError> {
        let ok = (MIN_ARGON2_M_COST_KIB..=MAX_ARGON2_M_COST_KIB).contains(&m_cost_kib)
            && (MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&t_cost)
            && (MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&p_cost);
        if ok {
            Ok(())
        } else {
            Err(KeystoreError::KdfParamsOutOfRange {
                m_cost_kib,
                t_cost,
                p_cost,
            })
        }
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
        Self::check_params(m_cost_kib, t_cost, p_cost)?;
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
        let address = mldsa_seed.public_key().to_pubkey_hash();
        let has_kem = mlkem_seed.is_some();
        let aad = Self::build_aad(
            KEYSTORE_VERSION,
            KEYSTORE_KDF,
            m_cost_kib,
            t_cost,
            p_cost,
            &salt,
            &address,
            has_kem,
        );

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

        Ok(Self {
            version: KEYSTORE_VERSION,
            kdf: KEYSTORE_KDF.to_string(),
            m_cost_kib,
            t_cost,
            p_cost,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
            address_hex: hex::encode(address),
            has_kem,
        })
    }

    /// Decrypts the keystore with `password`, returning `(MlDsaSecretSeed, Option<PqKemSecretKey>)`
    /// while zeroizing intermediate key/plaintext buffers immediately.
    pub fn open(
        &self,
        password: &str,
    ) -> Result<(MlDsaSecretSeed, Option<PqKemSecretKey>), KeystoreError> {
        if self.version != KEYSTORE_VERSION {
            return Err(KeystoreError::UnsupportedVersion(self.version));
        }
        if self.kdf != KEYSTORE_KDF {
            return Err(KeystoreError::UnsupportedKdf(self.kdf.clone()));
        }
        Self::check_params(self.m_cost_kib, self.t_cost, self.p_cost)?;
        let address = hex::decode(&self.address_hex).map_err(|_| KeystoreError::Decrypt)?;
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
            &self.kdf,
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            &salt,
            &address,
            self.has_kem,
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

        // Defense in depth: the AEAD already authenticates both fields, but never hand back a
        // key whose public metadata disagrees with it.
        if dsa.public_key().to_pubkey_hash()[..] != address[..] || kem.is_some() != self.has_kem {
            return Err(KeystoreError::MetadataMismatch);
        }

        Ok((dsa, kem))
    }

    /// Writes the keystore atomically (temp file in the same directory, `fsync`, `rename`) with
    /// owner-only permissions (`0o600` on Unix), so a crash never leaves a truncated keystore
    /// and other local users cannot copy it for an offline password-guessing attack.
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), KeystoreError> {
        use std::io::Write;

        let path = path.as_ref();
        let json = serde_json::to_string_pretty(self)?;
        let file_name = path
            .file_name()
            .ok_or_else(|| std::io::Error::other("keystore path has no file name"))?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(".tmp-{}", std::process::id()));
        let tmp = path.with_file_name(tmp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let result = (|| {
            let mut f = opts.open(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(result?)
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, KeystoreError> {
        let json = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&json)?)
    }
}
