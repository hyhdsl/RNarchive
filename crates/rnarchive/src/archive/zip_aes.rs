// SPDX-License-Identifier: GPL-3.0-or-later

//! WinZip AES (AE-1/AE-2) primitives for the ZIP adapter.
//!
//! The wire format is the WinZip AES extension, not a custom construction:
//! PBKDF2-HMAC-SHA1 (1000 iterations) derives an encryption key, an
//! authentication key and two password-verification bytes; AES-CTR uses a
//! 128-bit **little-endian** counter starting at 1; ciphertext is followed by
//! the first 10 bytes of HMAC-SHA1 over that ciphertext. The salt length is
//! 8/12/16 bytes for AES-128/192/256. AE-1 stores the plaintext CRC in the ZIP
//! header, while AE-2 stores zero; both use the same authentication code.
//!
//! Passwords are UTF-8 bytes for ZIP AES. This module deliberately accepts a
//! string/byte slice rather than the 7z `Password` type, whose UTF-16LE
//! encoding is specific to 7z and would be wrong for WinZip AES.

use std::io::{self, Read, Write};

use aes::{Aes128, Aes192, Aes256};
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128LE;
use ctutils::CtEq;
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;

use crate::{ErrorCode, RnError};

/// ZIP compression method code that means "AES-encrypted entry".
pub(crate) const METHOD_AES: u16 = 99;
/// WinZip AES extra-field ID.
pub(crate) const AES_EXTRA_ID: u16 = 0x9901;
/// AE-1 vendor version (stores the plaintext CRC in the ZIP header).
pub(crate) const VENDOR_VERSION_AE1: u16 = 1;
/// AE-2 vendor version (stores zero in the ZIP CRC field).
pub(crate) const VENDOR_VERSION_AE2: u16 = 2;
/// AES-128 strength value in the AES extra field.
pub(crate) const STRENGTH_128: u8 = 1;
/// AES-192 strength value in the AES extra field.
pub(crate) const STRENGTH_192: u8 = 2;
/// AES-256 strength value in the AES extra field.
pub(crate) const STRENGTH_256: u8 = 3;
/// PBKDF2 iteration count fixed by the WinZip AES specification.
const KDF_ITERATIONS: u32 = 1_000;
/// Authentication code length (HMAC-SHA1 truncated to 80 bits).
const AUTH_CODE_LEN: usize = 10;
/// AES block size in bytes.
const AES_BLOCK_LEN: usize = 16;
/// Counter IV: WinZip AES starts its 128-bit little-endian counter at 1.
const WINZIP_CTR_IV: [u8; AES_BLOCK_LEN] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Parsed AES extra-field metadata for one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZipAesInfo {
    /// Vendor version: AE-1 or AE-2.
    pub(crate) vendor_version: u16,
    /// Strength: 1=AES-128, 2=AES-192, 3=AES-256.
    pub(crate) strength: u8,
    /// Actual compression method hidden behind method 99.
    pub(crate) actual_method: u16,
}

impl ZipAesInfo {
    /// Creates AE-2 metadata for a new encrypted entry.
    pub(crate) const fn new_ae2(strength: u8, actual_method: u16) -> Self {
        Self {
            vendor_version: VENDOR_VERSION_AE2,
            strength,
            actual_method,
        }
    }

    /// Returns the AES key length in bytes for this strength.
    pub(crate) fn key_len(self) -> usize {
        match self.strength {
            STRENGTH_128 => 16,
            STRENGTH_192 => 24,
            STRENGTH_256 => 32,
            _ => 0,
        }
    }

    /// Returns the salt length dictated by the key length.
    pub(crate) fn salt_len(self) -> usize {
        self.key_len() / 2
    }

    /// Returns the fixed per-file overhead beyond ciphertext: salt + verifier
    /// + authentication code.
    pub(crate) fn overhead(self) -> u64 {
        self.salt_len() as u64 + 2 + AUTH_CODE_LEN as u64
    }

    /// Parses the seven-byte payload of extra field 0x9901.
    ///
    /// Extra fields may grow in future vendor revisions, so bytes after the
    /// known seven are ignored. Unknown vendor IDs/versions and unknown
    /// strengths are rejected rather than guessed; an actual method outside
    /// the ZIP profile is reported as `unsupported-method` by the caller.
    pub(crate) fn parse(data: &[u8]) -> Result<Self, RnError> {
        if data.len() < 7 {
            return Err(corrupt("WinZip AES extra field is truncated"));
        }
        let vendor_version = u16::from_le_bytes([data[0], data[1]]);
        if data[2] != b'A' || data[3] != b'E' {
            return Err(corrupt("WinZip AES extra field has an unknown vendor ID"));
        }
        if vendor_version != VENDOR_VERSION_AE1 && vendor_version != VENDOR_VERSION_AE2 {
            return Err(RnError::new(
                ErrorCode::UnsupportedFeature,
                format!("WinZip AES vendor version {vendor_version} is not supported"),
            ));
        }
        let strength = data[4];
        if !matches!(strength, STRENGTH_128 | STRENGTH_192 | STRENGTH_256) {
            return Err(RnError::new(
                ErrorCode::UnsupportedFeature,
                format!("WinZip AES strength {strength} is not supported"),
            ));
        }
        let actual_method = u16::from_le_bytes([data[5], data[6]]);
        Ok(Self {
            vendor_version,
            strength,
            actual_method,
        })
    }

    /// Serializes the seven-byte AES extra payload (header ID/length excluded).
    pub(crate) fn to_payload(self) -> [u8; 7] {
        let mut payload = [0_u8; 7];
        payload[0..2].copy_from_slice(&self.vendor_version.to_le_bytes());
        payload[2] = b'A';
        payload[3] = b'E';
        payload[4] = self.strength;
        payload[5..7].copy_from_slice(&self.actual_method.to_le_bytes());
        payload
    }
}

/// Derived WinZip AES key material for one entry.
struct ZipAesKeys {
    encryption_key: Vec<u8>,
    authentication_key: Vec<u8>,
    password_verification: [u8; 2],
}

/// Derives encryption/authentication keys and the two verification bytes.
///
/// The password is encoded as UTF-8. `salt` length is validated against the
/// strength; PBKDF2 output is `2 * key_len + 2` bytes in the order
/// encryption-key, authentication-key, verification-value.
fn derive_keys(password: &str, salt: &[u8], info: ZipAesInfo) -> Result<ZipAesKeys, RnError> {
    let key_len = info.key_len();
    if key_len == 0 || salt.len() != info.salt_len() {
        return Err(corrupt("WinZip AES key parameters are invalid"));
    }
    let mut derived = vec![0_u8; key_len * 2 + 2];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, KDF_ITERATIONS, &mut derived);
    let encryption_key = derived[..key_len].to_vec();
    let authentication_key = derived[key_len..key_len * 2].to_vec();
    let password_verification = [derived[key_len * 2], derived[key_len * 2 + 1]];
    Ok(ZipAesKeys {
        encryption_key,
        authentication_key,
        password_verification,
    })
}

/// AES-CTR instance selected by the strength byte.
enum AesCtr {
    Aes128(Ctr128LE<Aes128>),
    Aes192(Ctr128LE<Aes192>),
    Aes256(Ctr128LE<Aes256>),
}

impl AesCtr {
    /// Constructs the WinZip little-endian counter stream for `key`.
    fn new(key: &[u8], info: ZipAesInfo) -> Result<Self, RnError> {
        let invalid = |_| corrupt("WinZip AES CTR initialization failed");
        match info.strength {
            STRENGTH_128 => Ok(Self::Aes128(
                Ctr128LE::<Aes128>::new_from_slices(key, &WINZIP_CTR_IV).map_err(invalid)?,
            )),
            STRENGTH_192 => Ok(Self::Aes192(
                Ctr128LE::<Aes192>::new_from_slices(key, &WINZIP_CTR_IV).map_err(invalid)?,
            )),
            STRENGTH_256 => Ok(Self::Aes256(
                Ctr128LE::<Aes256>::new_from_slices(key, &WINZIP_CTR_IV).map_err(invalid)?,
            )),
            _ => Err(corrupt("WinZip AES strength is invalid")),
        }
    }

    /// Applies the AES-CTR keystream in place (encrypt and decrypt are equal).
    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128(cipher) => cipher.apply_keystream(data),
            Self::Aes192(cipher) => cipher.apply_keystream(data),
            Self::Aes256(cipher) => cipher.apply_keystream(data),
        }
    }
}

/// Streaming WinZip AES encryptor for one ZIP entry.
///
/// Construction writes the random salt and the two password-verification bytes
/// directly to `output`; every subsequent `write` encrypts plaintext, updates
/// the HMAC over ciphertext and then writes ciphertext. `finish` appends the
/// ten-byte authentication code and returns the ciphertext byte count.
pub(crate) struct ZipAesEncryptWriter<W: Write> {
    output: W,
    cipher: AesCtr,
    hmac: Hmac<Sha1>,
    ciphertext_len: u64,
}

impl<W: Write> ZipAesEncryptWriter<W> {
    /// Writes salt/verifier and initializes the CTR and HMAC state.
    pub(crate) fn new(mut output: W, password: &str, info: ZipAesInfo) -> Result<Self, RnError> {
        let mut salt = vec![0_u8; info.salt_len()];
        getrandom::fill(&mut salt)
            .map_err(|error| io_error("failed to generate ZIP AES salt", error))?;
        let keys = derive_keys(password, &salt, info)?;
        output
            .write_all(&salt)
            .map_err(|error| io_error("failed to write ZIP AES salt", error))?;
        output
            .write_all(&keys.password_verification)
            .map_err(|error| io_error("failed to write ZIP AES verifier", error))?;
        let cipher = AesCtr::new(&keys.encryption_key, info)?;
        let hmac = Hmac::<Sha1>::new_from_slice(&keys.authentication_key)
            .map_err(|_| corrupt("WinZip AES HMAC initialization failed"))?;
        Ok(Self {
            output,
            cipher,
            hmac,
            ciphertext_len: 0,
        })
    }

    /// Writes the authentication code and returns the wrapped writer and
    /// ciphertext length (excluding salt, verifier and authentication code).
    pub(crate) fn finish(mut self) -> Result<(W, u64), RnError> {
        let authentication = self.hmac.finalize().into_bytes();
        self.output
            .write_all(&authentication[..AUTH_CODE_LEN])
            .map_err(|error| io_error("failed to write ZIP AES authentication code", error))?;
        Ok((self.output, self.ciphertext_len))
    }
}

impl<W: Write> Write for ZipAesEncryptWriter<W> {
    /// Encrypts and authenticates each chunk. The returned count is the full
    /// input length because the writer either consumes the chunk completely or
    /// returns an I/O error.
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let mut remaining = buffer;
        while !remaining.is_empty() {
            let chunk_len = remaining.len().min(64 * 1024);
            let mut ciphertext = remaining[..chunk_len].to_vec();
            self.cipher.apply(&mut ciphertext);
            self.hmac.update(&ciphertext);
            self.output.write_all(&ciphertext)?;
            self.ciphertext_len = self
                .ciphertext_len
                .checked_add(chunk_len as u64)
                .ok_or_else(|| io::Error::other("ZIP AES ciphertext length overflow"))?;
            remaining = &remaining[chunk_len..];
        }
        Ok(buffer.len())
    }

    /// Flushes the wrapped output; the trailing authentication code is only
    /// emitted by [`Self::finish`].
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

/// Streaming WinZip AES decryptor for one ZIP entry.
///
/// Construction reads and validates the salt/verifier; `Read` consumes exactly
/// the declared ciphertext length, updates the HMAC over ciphertext and
/// decrypts in place. `finish` requires that all ciphertext was consumed and
/// verifies the authentication code before returning the inner reader.
pub(crate) struct ZipAesDecryptReader<R: Read> {
    inner: R,
    cipher: AesCtr,
    hmac: Hmac<Sha1>,
    remaining: u64,
    password_present: bool,
}

impl<R: Read> ZipAesDecryptReader<R> {
    /// Reads the salt/verifier and initializes decryption and HMAC state.
    ///
    /// A verifier mismatch is `password-required` for an empty password and
    /// `bad-password` for a supplied password. The verifier is only a quick
    /// check; the authentication code in `finish` is authoritative.
    pub(crate) fn new(
        mut inner: R,
        password: &str,
        info: ZipAesInfo,
        ciphertext_len: u64,
    ) -> Result<Self, RnError> {
        let mut salt = vec![0_u8; info.salt_len()];
        inner
            .read_exact(&mut salt)
            .map_err(|_| corrupt("WinZip AES salt is truncated"))?;
        let mut verifier = [0_u8; 2];
        inner
            .read_exact(&mut verifier)
            .map_err(|_| corrupt("WinZip AES password verifier is truncated"))?;
        let keys = derive_keys(password, &salt, info)?;
        let supplied = !password.is_empty();
        if !bool::from(keys.password_verification[..].ct_eq(&verifier)) {
            return Err(if supplied {
                bad_password("ZIP password is incorrect")
            } else {
                password_required("ZIP password is required for an encrypted entry")
            });
        }
        let cipher = AesCtr::new(&keys.encryption_key, info)?;
        let hmac = Hmac::<Sha1>::new_from_slice(&keys.authentication_key)
            .map_err(|_| corrupt("WinZip AES HMAC initialization failed"))?;
        Ok(Self {
            inner,
            cipher,
            hmac,
            remaining: ciphertext_len,
            password_present: supplied,
        })
    }

    /// Verifies that ciphertext was fully consumed and checks the 10-byte
    /// authentication code stored after it.
    pub(crate) fn finish(mut self) -> Result<R, RnError> {
        if self.remaining != 0 {
            return Err(corrupt(
                "encrypted ZIP entry did not consume all ciphertext",
            ));
        }
        let mut authentication = [0_u8; AUTH_CODE_LEN];
        self.inner
            .read_exact(&mut authentication)
            .map_err(|_| corrupt("WinZip AES authentication code is truncated"))?;
        if self.hmac.verify_truncated_left(&authentication).is_err() {
            return Err(if self.password_present {
                bad_password("ZIP password is incorrect (or encrypted data is corrupt)")
            } else {
                password_required("ZIP password is required for an encrypted entry")
            });
        }
        Ok(self.inner)
    }
}

impl<R: Read> Read for ZipAesDecryptReader<R> {
    /// Reads only within the declared ciphertext length, authenticates the
    /// ciphertext, then decrypts it in place.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buffer.is_empty() {
            return Ok(0);
        }
        let max = buffer
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let count = self.inner.read(&mut buffer[..max])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "encrypted ZIP data is truncated",
            ));
        }
        self.hmac.update(&buffer[..count]);
        self.cipher.apply(&mut buffer[..count]);
        self.remaining -= count as u64;
        Ok(count)
    }
}

/// Constructs a corrupt-data error with a short context.
fn corrupt(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::CorruptData, message)
}

/// Constructs a wrong-password error.
fn bad_password(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::BadPassword, message)
}

/// Constructs a missing-password error.
fn password_required(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::PasswordRequired, message)
}

/// Constructs an I/O error with context.
fn io_error(context: &str, error: impl std::fmt::Display) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}
