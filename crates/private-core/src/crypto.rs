//! Encryption: AES-256-GCM with a passphrase-derived master key.
//!
//! Key hierarchy:
//! - master key = Argon2id(passphrase, salt)  (PBKDF2-HMAC-SHA256 fallback)
//! - each file gets a random 32-byte file key, wrapped (encrypted) with the
//!   master key and stored in the manifest. Changing the passphrase then only
//!   re-wraps file keys + the manifest, never re-encrypts file contents.
//! - each chunk is encrypted with the file key, a fresh random 96-bit nonce,
//!   and AAD = `"<file_id>:<chunk_index>"` so chunks cannot be swapped between
//!   files or reordered without detection.
//!
//! Wire format for every encrypted blob: `nonce (12 B) || ciphertext || tag (16 B)`.

use crate::error::{Error, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
/// Plaintext encrypted into the vault header to verify the passphrase.
const VERIFIER_PLAINTEXT: &[u8] = b"private-drive-vault-v1";

pub type Key32 = [u8; KEY_LEN];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KdfKind {
    Argon2id,
    Pbkdf2Sha256,
}

/// Everything needed to re-derive the master key and check the passphrase.
/// Stored (in clear) as the first message / local header of a vault; it
/// contains no secret material beyond the salt and an encrypted verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u32,
    pub vault_id: String,
    pub kdf: KdfKind,
    /// Base64 salt.
    pub salt_b64: String,
    /// Argon2 memory cost in KiB (ignored for PBKDF2).
    pub argon2_m_cost_kib: u32,
    /// Argon2 time cost / PBKDF2 iteration count.
    pub iterations: u32,
    /// Base64 `nonce || AES-GCM(VERIFIER_PLAINTEXT)` under the master key.
    pub verifier_b64: String,
}

impl VaultHeader {
    /// Create a fresh vault header and return it with the derived master key.
    pub fn create(passphrase: &str) -> Result<(Self, Key32)> {
        Self::create_with_vault_id(passphrase, uuid::Uuid::new_v4().to_string())
    }

    /// Header baru untuk vault yang sama (ganti passphrase): salt dan
    /// verifier baru, `vault_id` tetap agar nama dokumen manifest
    /// tidak berubah. Master key hasil berbeda dari header lama.
    pub fn create_with_vault_id(passphrase: &str, vault_id: String) -> Result<(Self, Key32)> {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        // OWASP-ish Argon2id defaults: 64 MiB, t=3, p=1.
        let (m_cost, iterations) = (64 * 1024, 3);
        let key = derive_key_argon2id(passphrase, &salt, m_cost, iterations)?;
        let verifier = encrypt_blob(&key, VERIFIER_PLAINTEXT, b"verifier")?;
        Ok((
            Self {
                version: 1,
                vault_id,
                kdf: KdfKind::Argon2id,
                salt_b64: B64.encode(salt),
                argon2_m_cost_kib: m_cost,
                iterations,
                verifier_b64: B64.encode(verifier),
            },
            key,
        ))
    }

    /// Derive the master key from `passphrase` and verify it.
    pub fn unlock(&self, passphrase: &str) -> Result<Key32> {
        let salt = B64
            .decode(&self.salt_b64)
            .map_err(|e| Error::Crypto(format!("bad salt: {e}")))?;
        let key = match self.kdf {
            KdfKind::Argon2id => {
                derive_key_argon2id(passphrase, &salt, self.argon2_m_cost_kib, self.iterations)?
            }
            KdfKind::Pbkdf2Sha256 => derive_key_pbkdf2(passphrase, &salt, self.iterations),
        };
        let verifier = B64
            .decode(&self.verifier_b64)
            .map_err(|e| Error::Crypto(format!("bad verifier: {e}")))?;
        match decrypt_blob(&key, &verifier, b"verifier") {
            Ok(pt) if pt == VERIFIER_PLAINTEXT => Ok(key),
            _ => Err(Error::WrongPassphrase),
        }
    }
}

pub fn derive_key_argon2id(
    passphrase: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
) -> Result<Key32> {
    let params = Params::new(m_cost_kib, t_cost, 1, Some(KEY_LEN))
        .map_err(|e| Error::Crypto(format!("argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| Error::Crypto(format!("argon2: {e}")))?;
    Ok(key)
}

/// PBKDF2-HMAC-SHA256 fallback (e.g. for very low-memory devices).
/// Use >= 600_000 iterations (OWASP 2023 guidance for PBKDF2-HMAC-SHA256).
pub fn derive_key_pbkdf2(passphrase: &str, salt: &[u8], iterations: u32) -> Key32 {
    let mut key = [0u8; KEY_LEN];
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iterations, &mut key);
    key
}

pub fn random_key() -> Key32 {
    let mut key = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut key);
    key
}

/// Encrypt `plaintext`, returning `nonce || ciphertext||tag`.
pub fn encrypt_blob(key: &Key32, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("aes-gcm encrypt failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_blob(key: &Key32, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(Error::Crypto("ciphertext too short".into()));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(
            Nonce::from_slice(&blob[..NONCE_LEN]),
            Payload {
                msg: &blob[NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| Error::Crypto("aes-gcm decrypt failed (wrong key or tampered data)".into()))
}

fn chunk_aad(file_id: &str, index: u32) -> Vec<u8> {
    format!("{file_id}:{index}").into_bytes()
}

/// Encrypt one file chunk under its file key.
pub fn encrypt_chunk(
    file_key: &Key32,
    file_id: &str,
    index: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    encrypt_blob(file_key, plaintext, &chunk_aad(file_id, index))
}

pub fn decrypt_chunk(file_key: &Key32, file_id: &str, index: u32, blob: &[u8]) -> Result<Vec<u8>> {
    decrypt_blob(file_key, blob, &chunk_aad(file_id, index))
}

/// Wrap a file key with the master key; returns base64 for the manifest.
pub fn wrap_file_key(master: &Key32, file_id: &str, file_key: &Key32) -> Result<String> {
    Ok(B64.encode(encrypt_blob(
        master,
        file_key,
        format!("wrap:{file_id}").as_bytes(),
    )?))
}

pub fn unwrap_file_key(master: &Key32, file_id: &str, wrapped_b64: &str) -> Result<Key32> {
    let blob = B64
        .decode(wrapped_b64)
        .map_err(|e| Error::Crypto(format!("bad wrapped key: {e}")))?;
    let pt = decrypt_blob(master, &blob, format!("wrap:{file_id}").as_bytes())?;
    pt.as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("wrapped key has wrong length".into()))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_unlock_roundtrip_and_wrong_passphrase() {
        // Use cheap KDF params directly to keep the test fast; VaultHeader::create
        // uses production params (64 MiB / t=3).
        let (header, key) = VaultHeader::create("correct horse battery staple").unwrap();
        assert_eq!(header.unlock("correct horse battery staple").unwrap(), key);
        assert!(matches!(
            header.unlock("wrong"),
            Err(Error::WrongPassphrase)
        ));
    }

    #[test]
    fn pbkdf2_is_deterministic_and_salt_sensitive() {
        let a = derive_key_pbkdf2("pw", b"salt-a", 1_000);
        assert_eq!(a, derive_key_pbkdf2("pw", b"salt-a", 1_000));
        assert_ne!(a, derive_key_pbkdf2("pw", b"salt-b", 1_000));
        assert_ne!(a, derive_key_pbkdf2("pw2", b"salt-a", 1_000));
    }

    #[test]
    fn chunk_roundtrip_and_aad_binding() {
        let key = random_key();
        let blob = encrypt_chunk(&key, "file-1", 0, b"hello private").unwrap();
        assert_eq!(
            decrypt_chunk(&key, "file-1", 0, &blob).unwrap(),
            b"hello private"
        );
        // Same blob under a different index / file must fail (AAD mismatch).
        assert!(decrypt_chunk(&key, "file-1", 1, &blob).is_err());
        assert!(decrypt_chunk(&key, "file-2", 0, &blob).is_err());
        // Tampering must fail.
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(decrypt_chunk(&key, "file-1", 0, &bad).is_err());
        // Nonces are random: encrypting twice differs.
        assert_ne!(
            blob,
            encrypt_chunk(&key, "file-1", 0, b"hello private").unwrap()
        );
    }

    #[test]
    fn wrap_unwrap_file_key() {
        let master = random_key();
        let file_key = random_key();
        let wrapped = wrap_file_key(&master, "f1", &file_key).unwrap();
        assert_eq!(unwrap_file_key(&master, "f1", &wrapped).unwrap(), file_key);
        assert!(unwrap_file_key(&master, "other", &wrapped).is_err());
        assert!(unwrap_file_key(&random_key(), "f1", &wrapped).is_err());
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let key = random_key();
        let blob = encrypt_chunk(&key, "f", 0, b"").unwrap();
        assert_eq!(blob.len(), NONCE_LEN + 16);
        assert_eq!(decrypt_chunk(&key, "f", 0, &blob).unwrap(), b"");
    }
}
