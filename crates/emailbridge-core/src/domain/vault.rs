use crate::domain::types::{AppError, StorageError};
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const STREAM_MAGIC: &[u8; 4] = b"EBK1";
pub const STREAM_NONCE_PREFIX_LEN: usize = 7;
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const AEAD_TAG_LEN: usize = 16;
const BUFFER_NONCE_LEN: usize = 12;
const CSRF_DOMAIN_SEP: &[u8] = b"emailbridge:csrf:v1";

#[derive(Clone)]
pub struct VaultCipher {
    key: [u8; 32],
}

impl Drop for VaultCipher {
    fn drop(&mut self) {
        self.key.fill(0);
        std::hint::black_box(&mut self.key);
    }
}

impl std::fmt::Debug for VaultCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultCipher")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl VaultCipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, AppError> {
        let key: [u8; 32] = slice.try_into().map_err(|_| {
            AppError::Storage(StorageError::VaultIo(format!(
                "invalid master key length: expected 32 bytes, got {}",
                slice.len()
            )))
        })?;
        Ok(Self::new(key))
    }

    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// Encrypts a buffer using AES-256-GCM with a random 12-byte nonce prepended.
    pub fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!("cipher init failed: {e}")))
        })?;
        let mut nonce_bytes = [0u8; BUFFER_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher.encrypt(nonce, plaintext).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!("aes-gcm encrypt failed: {e}")))
        })?;
        let mut out = Vec::with_capacity(BUFFER_NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a buffer produced by `encrypt_bytes`, rejecting tampered tags or wrong keys.
    pub fn decrypt_bytes(&self, ciphertext: &[u8]) -> Result<Vec<u8>, AppError> {
        if ciphertext.len() < BUFFER_NONCE_LEN + AEAD_TAG_LEN {
            return Err(AppError::Storage(StorageError::VaultIo(
                "ciphertext too short".to_string(),
            )));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!("cipher init failed: {e}")))
        })?;
        let (nonce_bytes, payload) = ciphertext.split_at(BUFFER_NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);
        cipher.decrypt(nonce, payload).map_err(|_| {
            AppError::Storage(StorageError::VaultIo(
                "aes-gcm decrypt failed: invalid key or tampered payload".to_string(),
            ))
        })
    }

    /// Encrypts an arbitrary `Read` stream into `Write` using STREAM 64 KiB chunks (`EBK1` header).
    pub fn encrypt_stream_reader_writer<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), AppError> {
        encrypt_stream_reader_writer(&self.key, reader, writer)
    }

    /// Decrypts an `EBK1` STREAM 64 KiB payload from `Read` into `Write`.
    pub fn decrypt_stream_reader_writer<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), AppError> {
        decrypt_stream_reader_writer(&self.key, reader, writer)
    }
}

/// Encrypts `reader` into `writer` with `b"EBK1"` + 7B random nonce prefix and 64 KiB AEAD STREAM chunks.
pub fn encrypt_stream_reader_writer<R: Read, W: Write>(
    key: &[u8; 32],
    reader: &mut R,
    writer: &mut W,
) -> Result<(), AppError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!("cipher init failed: {e}")))
    })?;
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    OsRng.fill_bytes(&mut nonce_prefix);

    writer
        .write_all(STREAM_MAGIC)
        .and_then(|_| writer.write_all(&nonce_prefix))
        .map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "failed to write stream header: {e}"
            )))
        })?;

    let mut encryptor = EncryptorBE32::from_aead(cipher, (&nonce_prefix).into());
    let mut cur = Vec::with_capacity(STREAM_CHUNK_SIZE + AEAD_TAG_LEN);
    let mut next = Vec::with_capacity(STREAM_CHUNK_SIZE + AEAD_TAG_LEN);

    read_up_to(reader, &mut cur, STREAM_CHUNK_SIZE)?;
    loop {
        read_up_to(reader, &mut next, STREAM_CHUNK_SIZE)?;
        if next.is_empty() {
            encryptor
                .encrypt_last_in_place(STREAM_MAGIC, &mut cur)
                .map_err(|e| {
                    AppError::Storage(StorageError::VaultIo(format!(
                        "stream encrypt_last failed: {e}"
                    )))
                })?;
            writer.write_all(&cur).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "failed to write final stream chunk: {e}"
                )))
            })?;
            break;
        }
        encryptor
            .encrypt_next_in_place(STREAM_MAGIC, &mut cur)
            .map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "stream encrypt_next failed: {e}"
                )))
            })?;
        writer.write_all(&cur).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "failed to write stream chunk: {e}"
            )))
        })?;
        std::mem::swap(&mut cur, &mut next);
    }
    writer.flush().map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "failed to flush stream writer: {e}"
        )))
    })?;
    Ok(())
}

/// Decrypts an `EBK1` STREAM 64 KiB stream from `reader` into `writer`.
pub fn decrypt_stream_reader_writer<R: Read, W: Write>(
    key: &[u8; 32],
    reader: &mut R,
    writer: &mut W,
) -> Result<(), AppError> {
    let mut header = [0u8; 4 + STREAM_NONCE_PREFIX_LEN];
    read_exact_checked(reader, &mut header)?;
    if &header[..4] != STREAM_MAGIC {
        return Err(AppError::Storage(StorageError::VaultIo(
            "invalid backup stream magic header".to_string(),
        )));
    }
    let nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN] = header[4..]
        .try_into()
        .map_err(|_| AppError::Storage(StorageError::VaultIo("invalid nonce prefix".into())))?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!("cipher init failed: {e}")))
    })?;
    let mut decryptor = DecryptorBE32::from_aead(cipher, (&nonce_prefix).into());

    let encrypted_chunk_len = STREAM_CHUNK_SIZE + AEAD_TAG_LEN;
    let mut cur = Vec::with_capacity(encrypted_chunk_len);
    let mut next = Vec::with_capacity(encrypted_chunk_len);

    read_up_to(reader, &mut cur, encrypted_chunk_len)?;
    if cur.is_empty() {
        return Err(AppError::Storage(StorageError::VaultIo(
            "truncated backup stream: missing final tag".to_string(),
        )));
    }

    loop {
        read_up_to(reader, &mut next, encrypted_chunk_len)?;
        if next.is_empty() {
            decryptor
                .decrypt_last_in_place(STREAM_MAGIC, &mut cur)
                .map_err(|_| {
                    AppError::Storage(StorageError::VaultIo(
                        "stream decrypt_last failed: invalid key or corrupted backup".to_string(),
                    ))
                })?;
            writer.write_all(&cur).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "failed to write final decrypted chunk: {e}"
                )))
            })?;
            break;
        }
        if cur.len() != encrypted_chunk_len {
            return Err(AppError::Storage(StorageError::VaultIo(
                "corrupted non-final stream chunk size".to_string(),
            )));
        }
        decryptor
            .decrypt_next_in_place(STREAM_MAGIC, &mut cur)
            .map_err(|_| {
                AppError::Storage(StorageError::VaultIo(
                    "stream decrypt_next failed: invalid key or corrupted backup".to_string(),
                ))
            })?;
        writer.write_all(&cur).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "failed to write decrypted chunk: {e}"
            )))
        })?;
        std::mem::swap(&mut cur, &mut next);
    }
    writer.flush().map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "failed to flush decrypted stream writer: {e}"
        )))
    })?;
    Ok(())
}

fn read_up_to<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, AppError> {
    buf.resize(max_bytes, 0);
    let mut total = 0;
    while total < max_bytes {
        match reader.read(&mut buf[total..max_bytes]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(AppError::Storage(StorageError::VaultIo(format!(
                    "stream read failed: {e}"
                ))))
            }
        }
    }
    buf.truncate(total);
    Ok(total)
}

fn read_exact_checked<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), AppError> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => {
                return Err(AppError::Storage(StorageError::VaultIo(
                    "unexpected EOF reading stream header".to_string(),
                )))
            }
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(AppError::Storage(StorageError::VaultIo(format!(
                    "header read failed: {e}"
                ))))
            }
        }
    }
    Ok(())
}

/// Derives the CSRF HMAC subkey from the 32-byte master key.
pub fn derive_csrf_key(master_key: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(master_key)
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(CSRF_DOMAIN_SEP);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Derives a deterministic, statelessly-recomputable Base64Url CSRF token for a session.
pub fn derive_csrf_token(csrf_key: &[u8; 32], session_id_hash: &str, csrf_nonce: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(csrf_key)
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(session_id_hash.as_bytes());
    mac.update(b":");
    mac.update(csrf_nonce.as_bytes());
    let tag = mac.finalize().into_bytes();
    URL_SAFE_NO_PAD.encode(tag)
}

/// Constant-time verification of a candidate CSRF token against `session_id_hash` and `csrf_nonce`.
pub fn verify_csrf_token(
    csrf_key: &[u8; 32],
    session_id_hash: &str,
    csrf_nonce: &str,
    candidate: &str,
) -> bool {
    let expected = derive_csrf_token(csrf_key, session_id_hash, csrf_nonce);
    expected.len() == candidate.len() && bool::from(expected.as_bytes().ct_eq(candidate.as_bytes()))
}

fn build_argon2id() -> Result<Argon2<'static>, AppError> {
    // OWASP baseline (19 MiB, 2 iterations, 1 lane): 2 concurrent calls <= 38 MiB << 128 MiB budget.
    let params = Params::new(19_456, 2, 1, Some(32)).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!("argon2 params failed: {e}")))
    })?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hashes a CEO passphrase with Argon2id and a fresh random salt.
pub fn hash_passphrase(passphrase: &SecretString) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = build_argon2id()?;
    let hash = argon2
        .hash_password(passphrase.expose_secret().as_bytes(), &salt)
        .map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!("argon2 hash failed: {e}")))
        })?;
    Ok(hash.to_string())
}

/// Verifies a passphrase against an Argon2id PHC hash string.
pub fn verify_passphrase(passphrase: &SecretString, phc_hash: &str) -> Result<bool, AppError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "invalid argon2 phc hash: {e}"
        )))
    })?;
    let argon2 = Argon2::default();
    match argon2.verify_password(passphrase.expose_secret().as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(AppError::Storage(StorageError::VaultIo(format!(
            "argon2 verify failed: {e}"
        )))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn tdd_u01_vault_cipher_stream_64kib_and_csrf_hmac() {
        let key = [0x42u8; 32];
        let wrong_key = [0x99u8; 32];
        let cipher = VaultCipher::new(key);
        let wrong_cipher = VaultCipher::new(wrong_key);

        // 1. Buffer AES-256-GCM encrypt/decrypt + tamper/wrong-key rejection
        let secret_payload = b"oauth_refresh_token=1//0abcd-secret";
        let encrypted = cipher.encrypt_bytes(secret_payload).unwrap();
        assert_ne!(encrypted.as_slice(), secret_payload);
        assert_eq!(cipher.decrypt_bytes(&encrypted).unwrap(), secret_payload);
        assert!(wrong_cipher.decrypt_bytes(&encrypted).is_err());

        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(cipher.decrypt_bytes(&tampered).is_err());

        // 2. STREAM 64 KiB AEAD across multi-chunk and exact-boundary payloads
        let multi_chunk: Vec<u8> = (0..(STREAM_CHUNK_SIZE * 2 + 1234))
            .map(|i| (i % 251) as u8)
            .collect();
        let mut enc_stream = Vec::new();
        cipher
            .encrypt_stream_reader_writer(&mut Cursor::new(&multi_chunk), &mut enc_stream)
            .unwrap();
        assert_eq!(&enc_stream[..4], b"EBK1");

        let mut dec_stream = Vec::new();
        cipher
            .decrypt_stream_reader_writer(&mut Cursor::new(&enc_stream), &mut dec_stream)
            .unwrap();
        assert_eq!(dec_stream, multi_chunk);

        // Exact 64 KiB boundary & empty stream edge cases
        for exact_len in [0usize, STREAM_CHUNK_SIZE] {
            let data = vec![0xABu8; exact_len];
            let mut enc = Vec::new();
            cipher
                .encrypt_stream_reader_writer(&mut Cursor::new(&data), &mut enc)
                .unwrap();
            let mut dec = Vec::new();
            cipher
                .decrypt_stream_reader_writer(&mut Cursor::new(&enc), &mut dec)
                .unwrap();
            assert_eq!(dec, data);
        }

        // Wrong key & truncation must fail stream decryption
        let mut bad_dec = Vec::new();
        assert!(wrong_cipher
            .decrypt_stream_reader_writer(&mut Cursor::new(&enc_stream), &mut bad_dec)
            .is_err());
        let truncated = &enc_stream[..enc_stream.len() - 2000];
        let mut trunc_dec = Vec::new();
        assert!(cipher
            .decrypt_stream_reader_writer(&mut Cursor::new(truncated), &mut trunc_dec)
            .is_err());

        // 3. CSRF HMAC derivation & constant-time verify
        let csrf_key = derive_csrf_key(&key);
        let csrf_key_2 = derive_csrf_key(&key);
        assert_eq!(csrf_key, csrf_key_2);
        assert_ne!(csrf_key, derive_csrf_key(&wrong_key));

        let tok_a = derive_csrf_token(&csrf_key, "sess_hash_123", "nonce_abc");
        let tok_b = derive_csrf_token(&csrf_key, "sess_hash_123", "nonce_abc");
        assert_eq!(tok_a, tok_b);
        assert!(verify_csrf_token(
            &csrf_key,
            "sess_hash_123",
            "nonce_abc",
            &tok_a
        ));
        assert!(!verify_csrf_token(
            &csrf_key,
            "sess_hash_123",
            "nonce_other",
            &tok_a
        ));
        assert!(!verify_csrf_token(
            &csrf_key,
            "sess_hash_123",
            "nonce_abc",
            "wrong_token"
        ));
    }

    #[test]
    fn tdd_u02_argon2id_passphrase_verify() {
        let pass = SecretString::from("CEO-Passphrase-2026!".to_string());
        let wrong = SecretString::from("wrong-passphrase".to_string());
        let phc = hash_passphrase(&pass).unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_passphrase(&pass, &phc).unwrap());
        assert!(!verify_passphrase(&wrong, &phc).unwrap());
    }
}
