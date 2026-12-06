//! Central email-less account and authentication subsystem for LibreOkey.
//!
//! Submodules:
//! - [`crypto`]: Username/password validation, Argon2id PHC hashing, CSPRNG recovery codes, and SHA-256 token helpers
//! - [`pow`]: Lightweight deterministic SHA-256 Proof-of-Work verification and client solver
//! - [`rate_limit`]: Sliding-window per-IP rate limiting with `retry_after_ms` backoff hints
//! - [`suggestions`]: Similar, guaranteed-available username suggestions on registration conflict
//! - [`store`]: [`AuthStore`] persistence seam with [`PostgresAuthStore`] and [`InMemoryAuthStore`]
//! - [`service`]: [`AuthService`] orchestrating register, login, recover, resume, and inactivity purge
//! - [`cleanup`]: Periodic background worker purging inactive accounts past `inactive_account_ttl_days`

pub mod cleanup;
pub mod crypto;
pub mod pow;
pub mod rate_limit;
pub mod service;
pub mod store;
pub mod suggestions;

pub use cleanup::{
    DEFAULT_CLEANUP_INTERVAL, run_inactive_account_cleanup_once, spawn_inactive_account_cleanup,
};
pub use crypto::{
    Argon2Config, CryptoError, DeviceFingerprintError, MAX_DEVICE_FINGERPRINT_LEN,
    MAX_PASSWORD_LEN, MAX_USERNAME_LEN, MIN_PASSWORD_LEN, MIN_USERNAME_LEN,
    PasswordValidationError, RECOVERY_CODE_ALPHABET, RECOVERY_CODE_GROUP_LEN, RECOVERY_CODE_GROUPS,
    RECOVERY_CODE_PREFIX, SESSION_TOKEN_BYTES, UsernameValidationError, ValidatedUsername,
    constant_time_eq, generate_recovery_code, generate_session_token, hash_device_fingerprint,
    hash_secret_argon2id, hash_session_token, normalize_and_validate_username,
    normalize_recovery_code, validate_device_fingerprint, validate_password,
    verify_secret_argon2id,
};
pub use pow::{POW_DOMAIN_PREFIX, leading_zero_bits, pow_digest, solve_pow, verify_pow};
pub use rate_limit::{
    BRUTE_FORCE_WINDOW, BucketPolicy, DEFAULT_LOGIN_RATE_LIMIT, DEFAULT_RECOVER_RATE_LIMIT,
    IpRateLimiter, REGISTER_WINDOW, RateLimitBucket, RateLimitConfig, RateLimitExceeded,
};
pub use service::{AuthResult, AuthService, BearerAuthError};
pub use store::{
    AccountRecord, AuthStore, AuthStoreError, BoxFuture, InMemoryAuthStore, NewAccount, NewSession,
    PostgresAuthStore, SessionRecord,
};
pub use suggestions::{DEFAULT_SUGGESTION_COUNT, suggest_available_usernames};
