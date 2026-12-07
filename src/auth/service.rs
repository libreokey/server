//! High-level central authentication service coordinating validation, Proof-of-Work,
//! per-IP rate limiting, Argon2id hashing, username suggestions, sessions, recovery,
//! and inactive-account purging.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Duration, Utc};
use libreokey_protocol::{
    AccountId, Authenticated, ErrorCode, LoginAccount, ProtocolErrorPayload, RecoverAccount,
    RegisterAccount, RegisteredAccount, ResumeSession, SessionToken,
};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::auth::crypto::{
    Argon2Config, MAX_PASSWORD_LEN, MAX_USERNAME_LEN, MIN_PASSWORD_LEN, MIN_USERNAME_LEN,
    constant_time_eq, generate_recovery_code, generate_session_token, hash_device_fingerprint,
    hash_secret_argon2id, hash_session_token, normalize_and_validate_username,
    normalize_recovery_code, validate_device_fingerprint, validate_password,
    verify_secret_argon2id,
};
use crate::auth::pow::verify_pow;
use crate::auth::rate_limit::{IpRateLimiter, RateLimitBucket, RateLimitConfig};
use crate::auth::store::{
    AccountRecord, AuthStore, AuthStoreError, NewAccount, NewSession, SessionRecord,
};
use crate::auth::suggestions::{DEFAULT_SUGGESTION_COUNT, suggest_available_usernames};
use crate::config::AuthSection;
use thiserror::Error;

/// Result type returned by [`AuthService`] operations, boxing [`ProtocolErrorPayload`] to keep
/// the stack footprint of happy-path results small.
pub type AuthResult<T> = Result<T, Box<ProtocolErrorPayload>>;

/// Errors returned when validating an HTTP `Authorization: Bearer <session_token>` header.
#[derive(Debug, Error)]
pub enum BearerAuthError {
    /// Provided bearer token is empty, expired, revoked, or belongs to a missing account.
    #[error("invalid or expired session token")]
    Unauthorized,
    /// Underlying authentication store failure.
    #[error("authentication store error: {0}")]
    Store(#[from] AuthStoreError),
}

/// Authoritative email-less account and session authentication service.
#[derive(Clone)]
pub struct AuthService {
    store: Arc<dyn AuthStore>,
    config: AuthSection,
    rate_limiter: Arc<IpRateLimiter>,
    argon2: Argon2Config,
    dummy_hash: Arc<OnceLock<String>>,
}

impl AuthService {
    /// Creates an [`AuthService`] with OWASP-aligned production Argon2id parameters and
    /// per-IP sliding-window rate limiting derived from `config`.
    pub fn new(store: Arc<dyn AuthStore>, config: AuthSection) -> Self {
        let rate_limiter = Arc::new(IpRateLimiter::from_register_per_hour(
            config.register_rate_limit_per_hour,
        ));
        Self {
            store,
            config,
            rate_limiter,
            argon2: Argon2Config::production(),
            dummy_hash: Arc::new(OnceLock::new()),
        }
    }

    /// Creates an [`AuthService`] with custom [`Argon2Config`] and [`RateLimitConfig`]
    /// (useful for fast deterministic unit and integration tests).
    pub fn with_options(
        store: Arc<dyn AuthStore>,
        config: AuthSection,
        argon2: Argon2Config,
        rate_limit_config: RateLimitConfig,
    ) -> Self {
        Self {
            store,
            config,
            rate_limiter: Arc::new(IpRateLimiter::new(rate_limit_config)),
            argon2,
            dummy_hash: Arc::new(OnceLock::new()),
        }
    }

    /// Returns the configured inactive account retention period in days.
    pub fn inactive_account_ttl_days(&self) -> u32 {
        self.config.inactive_account_ttl_days
    }

    /// Returns a reference to the backing [`AuthStore`].
    pub fn store(&self) -> &Arc<dyn AuthStore> {
        &self.store
    }

    /// Registers a new email-less account protected by per-IP rate limiting and Proof-of-Work.
    ///
    /// On username conflict, returns `ErrorCode::UsernameTaken` populated with similar,
    /// guaranteed-available username suggestions.
    pub async fn register_account(
        &self,
        req: RegisterAccount,
        client_ip: IpAddr,
    ) -> AuthResult<RegisteredAccount> {
        if let Err(exceeded) = self
            .rate_limiter
            .check_and_record(client_ip, RateLimitBucket::Register)
        {
            warn!(
                client_ip = %client_ip,
                retry_after_ms = exceeded.retry_after_ms,
                "rejected RegisterAccount: IP rate limit exceeded"
            );
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::RateLimited)
                    .with_retry_after_ms(exceeded.retry_after_ms),
            ));
        }

        let validated_username = normalize_and_validate_username(&req.username).map_err(|err| {
            Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::InvalidUsername)
                    .with_detail("reason", err.reason_code())
                    .with_detail("min_length", MIN_USERNAME_LEN.to_string())
                    .with_detail("max_length", MAX_USERNAME_LEN.to_string()),
            )
        })?;

        validate_password(&req.password).map_err(|err| {
            Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                    .with_detail("field", "password")
                    .with_detail("reason", err.reason_code())
                    .with_detail("min_length", MIN_PASSWORD_LEN.to_string())
                    .with_detail("max_length", MAX_PASSWORD_LEN.to_string()),
            )
        })?;

        let device_fp = validate_device_fingerprint(&req.device_fingerprint).map_err(|_| {
            Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                    .with_detail("field", "device_fingerprint"),
            )
        })?;

        // Enforce lightweight SHA-256 Proof-of-Work before touching Argon2id or PostgreSQL.
        if !verify_pow(
            &validated_username.normalized,
            req.pow_nonce,
            self.config.pow_difficulty,
        ) {
            debug!(
                username = %validated_username.normalized,
                difficulty = self.config.pow_difficulty,
                "rejected RegisterAccount: invalid Proof-of-Work nonce"
            );
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::ProofOfWorkInvalid).with_detail(
                    "required_difficulty",
                    self.config.pow_difficulty.to_string(),
                ),
            ));
        }

        // Fast conflict check before spending CPU on Argon2id hashing.
        match self
            .store
            .is_username_taken(&validated_username.normalized)
            .await
        {
            Ok(true) => {
                return Err(Box::new(
                    self.username_taken_payload(&validated_username.canonical)
                        .await,
                ));
            }
            Ok(false) => {}
            Err(err) => {
                error!(error = %err, "failed checking username availability");
                return Err(internal_store_error());
            }
        }

        let recovery_code = generate_recovery_code();
        let password = req.password;
        let recovery_for_hash = recovery_code.clone();
        let argon2 = self.argon2;

        let (password_hash, recovery_code_hash) = tokio::task::spawn_blocking(move || {
            let pw_hash = hash_secret_argon2id(&password, argon2)?;
            let rc_hash = hash_secret_argon2id(&recovery_for_hash, argon2)?;
            Ok::<_, crate::auth::crypto::CryptoError>((pw_hash, rc_hash))
        })
        .await
        .map_err(|err| {
            error!(error = %err, "Argon2id worker task panicked or was cancelled");
            internal_store_error()
        })?
        .map_err(|err| {
            error!(error = %err, "Argon2id hashing failed during registration");
            internal_store_error()
        })?;

        let device_fp_hash = hash_device_fingerprint(device_fp);
        let now = Utc::now();
        let account_id = Uuid::new_v4();

        let account = match self
            .store
            .create_account(NewAccount {
                id: account_id,
                username: validated_username.canonical.clone(),
                username_normalized: validated_username.normalized.clone(),
                password_hash,
                recovery_code_hash,
                device_fingerprint_hash: Some(device_fp_hash.clone()),
                now,
            })
            .await
        {
            Ok(acc) => acc,
            Err(AuthStoreError::UsernameTaken) => {
                // Concurrent registration race: still return fresh available suggestions.
                return Err(Box::new(
                    self.username_taken_payload(&validated_username.canonical)
                        .await,
                ));
            }
            Err(err) => {
                error!(error = %err, "failed persisting new account");
                return Err(internal_store_error());
            }
        };

        let session_token = self
            .issue_session(account.id, device_fp_hash, client_ip, now)
            .await?;

        info!(
            account_id = %account.id,
            username = %account.username,
            "registered new LibreOkey account"
        );

        Ok(RegisteredAccount {
            account_id: uuid_to_account_id(account.id),
            username: account.username,
            session_token,
            recovery_code,
        })
    }

    /// Authenticates an existing account with username + password, binds the session to
    /// `device_fingerprint`, and updates `last_active_at`.
    pub async fn login_account(
        &self,
        req: LoginAccount,
        client_ip: IpAddr,
    ) -> AuthResult<Authenticated> {
        if let Err(exceeded) = self
            .rate_limiter
            .check_and_record(client_ip, RateLimitBucket::Login)
        {
            warn!(
                client_ip = %client_ip,
                retry_after_ms = exceeded.retry_after_ms,
                "rejected LoginAccount: IP rate limit exceeded"
            );
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::RateLimited)
                    .with_retry_after_ms(exceeded.retry_after_ms),
            ));
        }

        let device_fp = validate_device_fingerprint(&req.device_fingerprint).map_err(|_| {
            Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                    .with_detail("field", "device_fingerprint"),
            )
        })?;

        let normalized = req.username.trim().to_ascii_lowercase();
        if normalized.is_empty() || req.password.is_empty() {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::InvalidCredentials,
            )));
        }

        let account = self
            .store
            .find_account_by_username(&normalized)
            .await
            .map_err(|err| {
                error!(error = %err, "failed querying account during login");
                internal_store_error()
            })?;

        let Some(account) = account else {
            // Perform a dummy Argon2id check to reduce username-enumeration timing oracle.
            self.verify_against_dummy(req.password).await;
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::InvalidCredentials,
            )));
        };

        let password = req.password;
        let stored_hash = account.password_hash.clone();
        let valid =
            tokio::task::spawn_blocking(move || verify_secret_argon2id(&password, &stored_hash))
                .await
                .unwrap_or(false);

        if !valid {
            debug!(username = %account.username_normalized, "rejected LoginAccount: invalid password");
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::InvalidCredentials,
            )));
        }

        let now = Utc::now();
        let device_fp_hash = hash_device_fingerprint(device_fp);

        if let Err(err) = self
            .store
            .touch_account_activity(account.id, Some(device_fp_hash.clone()), now)
            .await
        {
            error!(error = %err, account_id = %account.id, "failed updating last_active_at on login");
            return Err(internal_store_error());
        }

        let session_token = self
            .issue_session(account.id, device_fp_hash, client_ip, now)
            .await?;

        debug!(account_id = %account.id, username = %account.username, "authenticated account via login");

        Ok(Authenticated {
            account_id: uuid_to_account_id(account.id),
            username: account.username,
            session_token,
            rarest_badge: None,
        })
    }

    /// Resets an account's password using its strictly one-time recovery code, rotates the
    /// recovery code so the previous code can never be reused, revokes all prior sessions,
    /// and returns a fresh session plus the newly issued replacement recovery code inside
    /// [`RegisteredAccount`].
    pub async fn recover_account(
        &self,
        req: RecoverAccount,
        client_ip: IpAddr,
    ) -> AuthResult<RegisteredAccount> {
        if let Err(exceeded) = self
            .rate_limiter
            .check_and_record(client_ip, RateLimitBucket::Recover)
        {
            warn!(
                client_ip = %client_ip,
                retry_after_ms = exceeded.retry_after_ms,
                "rejected RecoverAccount: IP rate limit exceeded"
            );
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::RateLimited)
                    .with_retry_after_ms(exceeded.retry_after_ms),
            ));
        }

        validate_password(&req.new_password).map_err(|err| {
            Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                    .with_detail("field", "new_password")
                    .with_detail("reason", err.reason_code())
                    .with_detail("min_length", MIN_PASSWORD_LEN.to_string())
                    .with_detail("max_length", MAX_PASSWORD_LEN.to_string()),
            )
        })?;

        let device_fp = validate_device_fingerprint(&req.device_fingerprint).map_err(|_| {
            Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                    .with_detail("field", "device_fingerprint"),
            )
        })?;

        let normalized_username = req.username.trim().to_ascii_lowercase();
        let normalized_code = normalize_recovery_code(&req.recovery_code);
        if normalized_username.is_empty() || normalized_code.is_empty() {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::InvalidRecoveryCode,
            )));
        }

        let account = self
            .store
            .find_account_by_username(&normalized_username)
            .await
            .map_err(|err| {
                error!(error = %err, "failed querying account during recovery");
                internal_store_error()
            })?;

        let Some(account) = account else {
            self.verify_against_dummy(normalized_code).await;
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::InvalidRecoveryCode,
            )));
        };

        let stored_recovery_hash = account.recovery_code_hash.clone();
        let valid = tokio::task::spawn_blocking(move || {
            verify_secret_argon2id(&normalized_code, &stored_recovery_hash)
        })
        .await
        .unwrap_or(false);

        if !valid {
            debug!(
                account_id = %account.id,
                "rejected RecoverAccount: invalid recovery code"
            );
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::InvalidRecoveryCode,
            )));
        }

        let new_recovery_code = generate_recovery_code();
        let new_password = req.new_password;
        let new_recovery_for_hash = new_recovery_code.clone();
        let argon2 = self.argon2;

        let (new_password_hash, new_recovery_code_hash) = tokio::task::spawn_blocking(move || {
            let pw_hash = hash_secret_argon2id(&new_password, argon2)?;
            let rc_hash = hash_secret_argon2id(&new_recovery_for_hash, argon2)?;
            Ok::<_, crate::auth::crypto::CryptoError>((pw_hash, rc_hash))
        })
        .await
        .map_err(|err| {
            error!(error = %err, "Argon2id worker task panicked during recovery");
            internal_store_error()
        })?
        .map_err(|err| {
            error!(error = %err, "Argon2id hashing failed during recovery");
            internal_store_error()
        })?;

        let now = Utc::now();
        let device_fp_hash = hash_device_fingerprint(device_fp);

        let updated_account = self
            .store
            .update_password_and_rotate_recovery(
                account.id,
                new_password_hash,
                new_recovery_code_hash,
                Some(device_fp_hash.clone()),
                now,
            )
            .await
            .map_err(|err| {
                error!(error = %err, account_id = %account.id, "failed rotating credentials during recovery");
                internal_store_error()
            })?;

        let session_token = self
            .issue_session(updated_account.id, device_fp_hash, client_ip, now)
            .await?;

        info!(
            account_id = %updated_account.id,
            username = %updated_account.username,
            "recovered account, rotated recovery code, and revoked prior sessions"
        );

        Ok(RegisteredAccount {
            account_id: uuid_to_account_id(updated_account.id),
            username: updated_account.username,
            session_token,
            recovery_code: new_recovery_code,
        })
    }

    /// Resumes an existing authenticated session after verifying token validity, expiry,
    /// non-revocation, and matching hashed `device_fingerprint`.
    pub async fn resume_session(
        &self,
        req: ResumeSession,
        client_ip: IpAddr,
    ) -> AuthResult<Authenticated> {
        let device_fp = validate_device_fingerprint(&req.device_fingerprint).map_err(|_| {
            Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                    .with_detail("field", "device_fingerprint"),
            )
        })?;

        let now = Utc::now();
        let token_hash = hash_session_token(req.session_token.as_str());
        let session = self
            .store
            .find_valid_session(&token_hash, now)
            .await
            .map_err(|err| {
                error!(error = %err, "failed looking up session token");
                internal_store_error()
            })?;

        let Some(session) = session else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::SessionExpired,
            )));
        };

        let provided_fp_hash = hash_device_fingerprint(device_fp);
        if !constant_time_eq(&session.device_fingerprint_hash, &provided_fp_hash) {
            warn!(
                account_id = %session.account_id,
                client_ip = %client_ip,
                "rejected ResumeSession: device fingerprint mismatch"
            );
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::SessionExpired)
                    .with_detail("reason", "device_fingerprint_mismatch"),
            ));
        }

        let account = self
            .store
            .find_account_by_id(session.account_id)
            .await
            .map_err(|err| {
                error!(error = %err, account_id = %session.account_id, "failed loading account on resume");
                internal_store_error()
            })?;

        let Some(account) = account else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::SessionExpired,
            )));
        };

        if let Err(err) = self
            .store
            .touch_account_activity(account.id, None, now)
            .await
        {
            error!(error = %err, account_id = %account.id, "failed updating last_active_at on resume");
            return Err(internal_store_error());
        }

        debug!(
            account_id = %account.id,
            username = %account.username,
            client_ip = %client_ip,
            "resumed authenticated session"
        );

        Ok(Authenticated {
            account_id: uuid_to_account_id(account.id),
            username: account.username,
            session_token: req.session_token,
            rarest_badge: None,
        })
    }

    /// Authenticates an HTTP `Authorization: Bearer <session_token>` token, refreshing
    /// `last_active_at` and returning the active [`AccountRecord`] and [`SessionRecord`].
    pub async fn authenticate_bearer_token(
        &self,
        raw_token: &str,
    ) -> Result<(AccountRecord, SessionRecord), BearerAuthError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(BearerAuthError::Unauthorized);
        }
        let now = Utc::now();
        let token_hash = hash_session_token(trimmed);
        let Some(session) = self.store.find_valid_session(&token_hash, now).await? else {
            return Err(BearerAuthError::Unauthorized);
        };
        let Some(account) = self.store.find_account_by_id(session.account_id).await? else {
            return Err(BearerAuthError::Unauthorized);
        };
        let _ = self
            .store
            .touch_account_activity(account.id, None, now)
            .await;
        Ok((account, session))
    }

    /// Updates `last_active_at` to `Utc::now()` for an authenticated account.
    pub async fn touch_activity(&self, account_id: Uuid) -> Result<(), AuthStoreError> {
        self.store
            .touch_account_activity(account_id, None, Utc::now())
            .await
    }

    /// Purges accounts inactive for longer than `config.inactive_account_ttl_days` at `Utc::now()`.
    pub async fn purge_inactive_accounts(&self) -> Result<u64, AuthStoreError> {
        self.purge_inactive_accounts_at(Utc::now()).await
    }

    /// Deterministic clock-injected variant of [`Self::purge_inactive_accounts`].
    pub async fn purge_inactive_accounts_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<u64, AuthStoreError> {
        let ttl_days = i64::from(self.config.inactive_account_ttl_days);
        let cutoff = now - Duration::days(ttl_days);
        self.store.purge_inactive_accounts(cutoff).await
    }

    async fn issue_session(
        &self,
        account_id: Uuid,
        device_fingerprint_hash: String,
        client_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> AuthResult<SessionToken> {
        let raw_token = generate_session_token();
        let token_hash = hash_session_token(&raw_token);
        let expires_at = now + Duration::hours(i64::from(self.config.session_ttl_hours));

        self.store
            .create_session(NewSession {
                id: Uuid::new_v4(),
                account_id,
                token_hash,
                device_fingerprint_hash,
                last_ip: Some(client_ip),
                expires_at,
                now,
            })
            .await
            .map_err(|err| {
                error!(error = %err, account_id = %account_id, "failed persisting new session");
                internal_store_error()
            })?;

        Ok(SessionToken::new(raw_token).expect("hex-encoded CSPRNG token is always valid"))
    }

    async fn username_taken_payload(&self, requested_username: &str) -> ProtocolErrorPayload {
        let suggestions = match suggest_available_usernames(
            requested_username,
            self.store.as_ref(),
            DEFAULT_SUGGESTION_COUNT,
        )
        .await
        {
            Ok(list) => list,
            Err(err) => {
                warn!(error = %err, "failed generating username suggestions");
                Vec::new()
            }
        };

        ProtocolErrorPayload::from_code(ErrorCode::UsernameTaken).with_suggestions(suggestions)
    }

    async fn verify_against_dummy(&self, secret: String) {
        let dummy_cell = Arc::clone(&self.dummy_hash);
        let argon2 = self.argon2;
        let _ = tokio::task::spawn_blocking(move || {
            let dummy = dummy_cell.get_or_init(|| {
                hash_secret_argon2id("libreokey-dummy-secret-for-timing", argon2)
                    .unwrap_or_default()
            });
            if !dummy.is_empty() {
                let _ = verify_secret_argon2id(&secret, dummy);
            }
        })
        .await;
    }
}

fn uuid_to_account_id(id: Uuid) -> AccountId {
    AccountId::new(id.to_string()).expect("UUID string is always a valid AccountId")
}

fn internal_store_error() -> Box<ProtocolErrorPayload> {
    Box::new(
        ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
            .with_detail("reason", "internal_auth_store_error"),
    )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::auth::pow::solve_pow;
    use crate::auth::store::InMemoryAuthStore;

    fn test_service(
        pow_difficulty: u8,
        register_limit: u32,
        ttl_days: u32,
    ) -> (Arc<InMemoryAuthStore>, AuthService) {
        let store = Arc::new(InMemoryAuthStore::new());
        let config = AuthSection {
            pow_difficulty,
            register_rate_limit_per_hour: register_limit,
            inactive_account_ttl_days: ttl_days,
            session_ttl_hours: 24,
        };
        let service = AuthService::with_options(
            Arc::clone(&store) as Arc<dyn AuthStore>,
            config,
            Argon2Config::fast_for_tests(),
            RateLimitConfig::from_register_per_hour(register_limit),
        );
        (store, service)
    }

    #[tokio::test]
    async fn inactive_account_purge_respects_default_180_day_and_custom_ttl() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        // 1. Default 180-day TTL
        let (store, service) = test_service(0, 100, 180);
        let old_acc = service
            .register_account(
                RegisterAccount {
                    username: "DormantPlayer".to_owned(),
                    password: "StrongPassword1!".to_owned(),
                    pow_nonce: 0,
                    device_fingerprint: "fp-dormant".to_owned(),
                },
                ip,
            )
            .await
            .unwrap();
        let active_acc = service
            .register_account(
                RegisterAccount {
                    username: "ActivePlayer".to_owned(),
                    password: "StrongPassword2!".to_owned(),
                    pow_nonce: 0,
                    device_fingerprint: "fp-active".to_owned(),
                },
                ip,
            )
            .await
            .unwrap();

        let now = Utc::now();
        let old_uuid = Uuid::parse_str(old_acc.account_id.as_str()).unwrap();
        let active_uuid = Uuid::parse_str(active_acc.account_id.as_str()).unwrap();
        store.set_account_last_active_at(old_uuid, now - Duration::days(181));
        store.set_account_last_active_at(active_uuid, now - Duration::days(179));

        let purged = service.purge_inactive_accounts_at(now).await.unwrap();
        assert_eq!(purged, 1);
        assert!(store.find_account_by_id(old_uuid).await.unwrap().is_none());
        assert!(
            store
                .find_account_by_id(active_uuid)
                .await
                .unwrap()
                .is_some()
        );

        // 2. Custom self-hosted 30-day TTL
        let (custom_store, custom_service) = test_service(0, 100, 30);
        let acc35 = custom_service
            .register_account(
                RegisterAccount {
                    username: "SelfHostedOld".to_owned(),
                    password: "StrongPassword3!".to_owned(),
                    pow_nonce: 0,
                    device_fingerprint: "fp-35".to_owned(),
                },
                ip,
            )
            .await
            .unwrap();
        let acc10 = custom_service
            .register_account(
                RegisterAccount {
                    username: "SelfHostedFresh".to_owned(),
                    password: "StrongPassword4!".to_owned(),
                    pow_nonce: 0,
                    device_fingerprint: "fp-10".to_owned(),
                },
                ip,
            )
            .await
            .unwrap();

        let id35 = Uuid::parse_str(acc35.account_id.as_str()).unwrap();
        let id10 = Uuid::parse_str(acc10.account_id.as_str()).unwrap();
        custom_store.set_account_last_active_at(id35, now - Duration::days(31));
        custom_store.set_account_last_active_at(id10, now - Duration::days(10));

        let purged_custom = custom_service
            .purge_inactive_accounts_at(now)
            .await
            .unwrap();
        assert_eq!(purged_custom, 1);
        assert!(
            custom_store
                .find_account_by_id(id35)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            custom_store
                .find_account_by_id(id10)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn pow_rejection_occurs_before_db_and_valid_pow_succeeds() {
        let (_store, service) = test_service(10, 10, 180);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        // Pick a nonce guaranteed invalid for difficulty 10.
        let valid_nonce = solve_pow("PowTester", 10);
        let bad_nonce = (0..10_000_u64)
            .find(|&n| !verify_pow("powtester", n, 10))
            .expect("must find an invalid nonce");

        let err = service
            .register_account(
                RegisterAccount {
                    username: "PowTester".to_owned(),
                    password: "StrongPassword1!".to_owned(),
                    pow_nonce: bad_nonce,
                    device_fingerprint: "fp-pow".to_owned(),
                },
                ip,
            )
            .await
            .expect_err("invalid PoW must be rejected");
        assert_eq!(err.code, ErrorCode::ProofOfWorkInvalid);

        let ok = service
            .register_account(
                RegisterAccount {
                    username: "PowTester".to_owned(),
                    password: "StrongPassword1!".to_owned(),
                    pow_nonce: valid_nonce,
                    device_fingerprint: "fp-pow".to_owned(),
                },
                ip,
            )
            .await
            .expect("solved PoW must be accepted");
        assert_eq!(ok.username, "PowTester");
    }
}
