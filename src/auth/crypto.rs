//! Cryptographic primitives, credential validation, and token helpers for central authentication.
//!
//! Responsibilities:
//! - Strict email-less username normalization and validation (`3..=24` ASCII alphanumeric, `_`, `-`)
//! - Password policy validation (`8..=128` characters) and Argon2id PHC hashing/verification
//! - CSPRNG one-time recovery code generation (`LOKY-XXXX-XXXX-XXXX`) using an unambiguous alphabet
//! - 256-bit CSPRNG session token generation and domain-separated SHA-256 hashing
//! - Constant-time byte comparison for stored hashes

use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Minimum allowed length (in characters) of a registered username.
pub const MIN_USERNAME_LEN: usize = 3;

/// Maximum allowed length (in characters) of a registered username.
pub const MAX_USERNAME_LEN: usize = 24;

/// Minimum allowed length (in Unicode scalar values) of an account password.
pub const MIN_PASSWORD_LEN: usize = 8;

/// Maximum allowed length (in bytes) of an account password to bound hashing cost.
pub const MAX_PASSWORD_LEN: usize = 128;

/// Maximum allowed length (in bytes) of a client device fingerprint string.
pub const MAX_DEVICE_FINGERPRINT_LEN: usize = 256;

/// Human-readable prefix for LibreOkey one-time account recovery codes.
pub const RECOVERY_CODE_PREFIX: &str = "LOKY";

/// Number of random character groups in a recovery code (`LOKY-XXXX-XXXX-XXXX`).
pub const RECOVERY_CODE_GROUPS: usize = 3;

/// Number of unambiguous characters per recovery code group.
pub const RECOVERY_CODE_GROUP_LEN: usize = 4;

/// Unambiguous uppercase alphanumeric alphabet for recovery codes (excludes `0`, `O`, `1`, `I`, `L`).
pub const RECOVERY_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// Number of CSPRNG bytes in a generated session bearer token (256 bits).
pub const SESSION_TOKEN_BYTES: usize = 32;

const SESSION_TOKEN_DOMAIN: &[u8] = b"libreokey:session:v1:";
const DEVICE_FINGERPRINT_DOMAIN: &[u8] = b"libreokey:device:v1:";

/// Validated canonical username paired with its case-insensitive lookup key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUsername {
    /// Trimmed display username preserving caller-chosen ASCII casing.
    pub canonical: String,
    /// Lowercase normalized username used for case-insensitive uniqueness checks.
    pub normalized: String,
}

/// Errors produced while validating a requested username.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UsernameValidationError {
    /// Username was shorter than [`MIN_USERNAME_LEN`].
    #[error("username must be at least {MIN_USERNAME_LEN} characters long")]
    TooShort,
    /// Username was longer than [`MAX_USERNAME_LEN`].
    #[error("username must be at most {MAX_USERNAME_LEN} characters long")]
    TooLong,
    /// Username contained characters outside ASCII alphanumeric, `_`, and `-`.
    #[error("username may only contain ASCII letters, digits, '_' and '-'")]
    InvalidCharacters,
    /// Username contained only punctuation (`_` / `-`) with no letters or digits.
    #[error("username must contain at least one ASCII letter or digit")]
    MissingAlphanumeric,
}

impl UsernameValidationError {
    /// Returns a stable machine-readable reason tag for `ProtocolErrorPayload::details`.
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::InvalidCharacters => "invalid_characters",
            Self::MissingAlphanumeric => "missing_alphanumeric",
        }
    }
}

/// Errors produced while validating a password during registration or recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PasswordValidationError {
    /// Password was shorter than [`MIN_PASSWORD_LEN`] characters.
    #[error("password must be at least {MIN_PASSWORD_LEN} characters long")]
    TooShort,
    /// Password exceeded [`MAX_PASSWORD_LEN`] bytes.
    #[error("password must be at most {MAX_PASSWORD_LEN} bytes long")]
    TooLong,
}

impl PasswordValidationError {
    /// Returns a stable machine-readable reason tag for `ProtocolErrorPayload::details`.
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::TooShort => "password_too_short",
            Self::TooLong => "password_too_long",
        }
    }
}

/// Errors produced while validating a client device fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeviceFingerprintError {
    /// Device fingerprint was empty or whitespace-only.
    #[error("device fingerprint must not be empty")]
    Empty,
    /// Device fingerprint exceeded [`MAX_DEVICE_FINGERPRINT_LEN`] bytes.
    #[error("device fingerprint must be at most {MAX_DEVICE_FINGERPRINT_LEN} bytes long")]
    TooLong,
    /// Device fingerprint contained ASCII or Unicode control characters.
    #[error("device fingerprint must not contain control characters")]
    ControlCharacters,
}

/// Errors returned by Argon2id hashing operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Configured Argon2id parameters were invalid.
    #[error("invalid Argon2id parameters: {0}")]
    InvalidParams(String),
    /// Argon2id password or recovery-code hashing failed.
    #[error("Argon2id hashing failed: {0}")]
    HashFailed(String),
}

/// Configurable Argon2id cost parameters.
///
/// Defaults to OWASP-aligned production parameters (`19 MiB` memory, `2` iterations, `1` lane).
/// Tests may construct [`Argon2Config::fast_for_tests`] to exercise real Argon2id PHC hashing
/// without spending hundreds of milliseconds per test case in debug builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Config {
    /// Memory cost in KiB (`m_cost`).
    pub memory_kib: u32,
    /// Number of iterations (`t_cost`).
    pub iterations: u32,
    /// Degree of parallelism (`p_cost`).
    pub parallelism: u32,
}

impl Argon2Config {
    /// Returns OWASP-recommended production Argon2id parameters (`19 MiB`, `t=2`, `p=1`).
    pub const fn production() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }

    /// Returns lightweight Argon2id parameters strictly intended for fast automated tests.
    pub const fn fast_for_tests() -> Self {
        Self {
            memory_kib: 256,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn build_hasher(self) -> Result<Argon2<'static>, CryptoError> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map_err(|err| CryptoError::InvalidParams(err.to_string()))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

impl Default for Argon2Config {
    fn default() -> Self {
        Self::production()
    }
}

/// Trims, validates, and normalizes a requested username.
///
/// Rules:
/// - Trimmed length must be in `3..=24` ASCII bytes.
/// - Every character must be ASCII alphanumeric, `_`, or `-`.
/// - Must contain at least one ASCII alphanumeric character.
pub fn normalize_and_validate_username(
    raw: &str,
) -> Result<ValidatedUsername, UsernameValidationError> {
    let trimmed = raw.trim();
    if trimmed.len() < MIN_USERNAME_LEN {
        return Err(UsernameValidationError::TooShort);
    }
    if trimmed.len() > MAX_USERNAME_LEN {
        return Err(UsernameValidationError::TooLong);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(UsernameValidationError::InvalidCharacters);
    }
    if !trimmed.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return Err(UsernameValidationError::MissingAlphanumeric);
    }

    Ok(ValidatedUsername {
        canonical: trimmed.to_owned(),
        normalized: trimmed.to_ascii_lowercase(),
    })
}

/// Validates password length bounds prior to Argon2id hashing.
pub fn validate_password(password: &str) -> Result<(), PasswordValidationError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(PasswordValidationError::TooShort);
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(PasswordValidationError::TooLong);
    }
    Ok(())
}

/// Validates and trims a client-supplied device fingerprint.
pub fn validate_device_fingerprint(raw: &str) -> Result<&str, DeviceFingerprintError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DeviceFingerprintError::Empty);
    }
    if trimmed.len() > MAX_DEVICE_FINGERPRINT_LEN {
        return Err(DeviceFingerprintError::TooLong);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DeviceFingerprintError::ControlCharacters);
    }
    Ok(trimmed)
}

/// Hashes a password or recovery code with Argon2id and a fresh CSPRNG salt in PHC format.
pub fn hash_secret_argon2id(secret: &str, config: Argon2Config) -> Result<String, CryptoError> {
    let argon2 = config.build_hasher()?;
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon2
        .hash_password(secret.as_bytes(), &salt)
        .map_err(|err| CryptoError::HashFailed(err.to_string()))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password or recovery code against a stored Argon2id PHC hash.
///
/// Returns `false` if the hash is malformed or does not match `secret`.
pub fn verify_secret_argon2id(secret: &str, phc_hash: &str) -> bool {
    let Ok(parsed_hash) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(secret.as_bytes(), &parsed_hash)
        .is_ok()
}

/// Generates a one-time human-readable recovery code (`LOKY-XXXX-XXXX-XXXX`) using OS CSPRNG.
///
/// Uses rejection sampling over [`RECOVERY_CODE_ALPHABET`] to guarantee uniform distribution
/// without modulo bias.
pub fn generate_recovery_code() -> String {
    let alphabet_len = RECOVERY_CODE_ALPHABET.len();
    let rejection_limit = (256 / alphabet_len) * alphabet_len;

    let mut code = String::with_capacity(
        RECOVERY_CODE_PREFIX.len() + RECOVERY_CODE_GROUPS * (RECOVERY_CODE_GROUP_LEN + 1),
    );
    code.push_str(RECOVERY_CODE_PREFIX);

    let mut buf = [0_u8; 32];
    for _group in 0..RECOVERY_CODE_GROUPS {
        code.push('-');
        let mut emitted = 0;
        while emitted < RECOVERY_CODE_GROUP_LEN {
            OsRng.fill_bytes(&mut buf);
            for &byte in &buf {
                if usize::from(byte) < rejection_limit {
                    let ch = RECOVERY_CODE_ALPHABET[usize::from(byte) % alphabet_len] as char;
                    code.push(ch);
                    emitted += 1;
                    if emitted == RECOVERY_CODE_GROUP_LEN {
                        break;
                    }
                }
            }
        }
    }

    code
}

/// Normalizes a user-submitted recovery code by trimming whitespace and uppercasing ASCII letters.
pub fn normalize_recovery_code(raw: &str) -> String {
    raw.trim().to_ascii_uppercase()
}

/// Generates a fresh 256-bit CSPRNG session bearer token encoded as lowercase hexadecimal.
pub fn generate_session_token() -> String {
    let mut bytes = [0_u8; SESSION_TOKEN_BYTES];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Computes the domain-separated SHA-256 hex digest of a raw session bearer token.
pub fn hash_session_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SESSION_TOKEN_DOMAIN);
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the domain-separated SHA-256 hex digest of a trimmed client device fingerprint.
pub fn hash_device_fingerprint(raw_fingerprint: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_FINGERPRINT_DOMAIN);
    hasher.update(raw_fingerprint.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Performs a constant-time equality check over two string slices.
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn username_validation_accepts_valid_and_normalizes_lowercase() {
        let valid = normalize_and_validate_username("  Okey_Ustasi-101  ").unwrap();
        assert_eq!(valid.canonical, "Okey_Ustasi-101");
        assert_eq!(valid.normalized, "okey_ustasi-101");

        let min_len = normalize_and_validate_username("abc").unwrap();
        assert_eq!(min_len.canonical, "abc");

        let max_len =
            normalize_and_validate_username("a".repeat(MAX_USERNAME_LEN).as_str()).unwrap();
        assert_eq!(max_len.canonical.len(), MAX_USERNAME_LEN);
    }

    #[test]
    fn username_validation_rejects_invalid_inputs() {
        assert_eq!(
            normalize_and_validate_username("ab"),
            Err(UsernameValidationError::TooShort)
        );
        assert_eq!(
            normalize_and_validate_username("   "),
            Err(UsernameValidationError::TooShort)
        );
        assert_eq!(
            normalize_and_validate_username(&"a".repeat(MAX_USERNAME_LEN + 1)),
            Err(UsernameValidationError::TooLong)
        );
        assert_eq!(
            normalize_and_validate_username("bad name"),
            Err(UsernameValidationError::InvalidCharacters)
        );
        assert_eq!(
            normalize_and_validate_username("user@mail.com"),
            Err(UsernameValidationError::InvalidCharacters)
        );
        assert_eq!(
            normalize_and_validate_username("şeker"),
            Err(UsernameValidationError::InvalidCharacters)
        );
        assert_eq!(
            normalize_and_validate_username("---"),
            Err(UsernameValidationError::MissingAlphanumeric)
        );
    }

    #[test]
    fn password_validation_enforces_length_bounds() {
        assert_eq!(
            validate_password("1234567"),
            Err(PasswordValidationError::TooShort)
        );
        assert!(validate_password("12345678").is_ok());
        assert_eq!(
            validate_password(&"x".repeat(MAX_PASSWORD_LEN + 1)),
            Err(PasswordValidationError::TooLong)
        );
    }

    #[test]
    fn argon2id_hashes_and_verifies_with_production_params() {
        let hash = hash_secret_argon2id("S3cureOkeyPass!", Argon2Config::production())
            .expect("production Argon2id hashing should succeed");
        assert!(hash.starts_with("$argon2id$v=19$"));
        assert!(verify_secret_argon2id("S3cureOkeyPass!", &hash));
        assert!(!verify_secret_argon2id("wrong-password", &hash));
        assert!(!verify_secret_argon2id("S3cureOkeyPass!", "not-a-phc-hash"));
    }

    #[test]
    fn recovery_codes_match_unambiguous_format_and_are_unique() {
        let mut seen = HashSet::new();
        for _ in 0..32 {
            let code = generate_recovery_code();
            let parts: Vec<&str> = code.split('-').collect();
            assert_eq!(parts.len(), 1 + RECOVERY_CODE_GROUPS);
            assert_eq!(parts[0], RECOVERY_CODE_PREFIX);
            for group in &parts[1..] {
                assert_eq!(group.len(), RECOVERY_CODE_GROUP_LEN);
                assert!(group.bytes().all(|b| RECOVERY_CODE_ALPHABET.contains(&b)));
            }
            assert!(seen.insert(code));
        }
    }

    #[test]
    fn session_tokens_and_hashes_are_domain_separated_and_constant_time() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_eq!(t1.len(), SESSION_TOKEN_BYTES * 2);
        assert_ne!(t1, t2);

        let h1 = hash_session_token(&t1);
        let fp_hash = hash_device_fingerprint(&t1);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, fp_hash);
        assert!(constant_time_eq(&h1, &hash_session_token(&t1)));
        assert!(!constant_time_eq(&h1, &fp_hash));
    }
}
