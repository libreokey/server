//! Similar, guaranteed-available username suggestion generator for registration conflicts.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::auth::crypto::{MAX_USERNAME_LEN, normalize_and_validate_username};
use crate::auth::store::{AuthStore, AuthStoreError};

/// Default number of available username suggestions returned on `ErrorCode::UsernameTaken`.
pub const DEFAULT_SUGGESTION_COUNT: usize = 5;

/// Curated clean and Okey-themed suffixes tried before numeric fallbacks.
const CURATED_SUFFIXES: &[&str] = &[
    "_101", "_okey", "2", "_42", "_34", "_06", "_35", "_tr", "_tas", "_istaka", "_pro", "_7",
    "_99", "101", "77",
];

/// Generates up to `count` similar, valid, guaranteed-available usernames for a conflicting
/// `requested_username` by querying `store`.
///
/// Every returned suggestion:
/// - Passes [`normalize_and_validate_username`] (3..=24 ASCII alphanumeric/`_`/`-`)
/// - Differs case-insensitively from `requested_username` and from all other returned suggestions
/// - Is verified untaken via [`AuthStore::is_username_taken`]
pub async fn suggest_available_usernames(
    requested_username: &str,
    store: &dyn AuthStore,
    count: usize,
) -> Result<Vec<String>, AuthStoreError> {
    if count == 0 {
        return Ok(Vec::new());
    }

    let base = sanitize_base(requested_username);
    let requested_normalized = requested_username.trim().to_ascii_lowercase();
    let stripped_digits_base = strip_trailing_digits(&base);

    let mut candidates = Vec::new();
    for suffix in CURATED_SUFFIXES {
        candidates.push(join_with_limit(&base, suffix));
    }

    if let Some(alt_base) = stripped_digits_base {
        for suffix in ["_101", "_okey", "2", "3", "_42", "_99"] {
            candidates.push(join_with_limit(alt_base, suffix));
        }
    }

    for num in 3..=64_u32 {
        candidates.push(join_with_limit(&base, &num.to_string()));
        candidates.push(join_with_limit(&base, &format!("_{num}")));
    }

    // Deterministic pseudo-random numeric suffixes as final fallback under heavy saturation.
    let hash_bytes = Sha256::digest(requested_normalized.as_bytes());
    for &chunk in hash_bytes.as_chunks::<2>().0 {
        let code = u16::from_be_bytes(chunk) % 9000 + 1000;
        candidates.push(join_with_limit(&base, &format!("_{code}")));
    }

    let mut seen = HashSet::new();
    seen.insert(requested_normalized);

    let mut available = Vec::with_capacity(count);
    for candidate in candidates {
        if available.len() >= count {
            break;
        }
        let Ok(validated) = normalize_and_validate_username(&candidate) else {
            continue;
        };
        if !seen.insert(validated.normalized.clone()) {
            continue;
        }
        if !store.is_username_taken(&validated.normalized).await? {
            available.push(validated.canonical);
        }
    }

    Ok(available)
}

fn sanitize_base(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
        .collect();
    if cleaned.is_empty() || !cleaned.bytes().any(|b| b.is_ascii_alphanumeric()) {
        "oyuncu".to_owned()
    } else {
        cleaned
    }
}

fn strip_trailing_digits(base: &str) -> Option<&str> {
    let trimmed = base.trim_end_matches(|ch: char| ch.is_ascii_digit() || ch == '_' || ch == '-');
    if trimmed.len() >= 3 && trimmed.len() < base.len() {
        Some(trimmed)
    } else {
        None
    }
}

fn join_with_limit(base: &str, suffix: &str) -> String {
    let max_base_len = MAX_USERNAME_LEN.saturating_sub(suffix.len());
    let truncated = if base.len() > max_base_len {
        base[..max_base_len].trim_end_matches(['_', '-'])
    } else {
        base
    };
    let effective_base = if truncated.is_empty() { "p" } else { truncated };

    // Avoid ugly double separators like `ali__101` when base ends with `_` and suffix starts with `_`.
    if (effective_base.ends_with('_') || effective_base.ends_with('-'))
        && (suffix.starts_with('_') || suffix.starts_with('-'))
    {
        format!("{effective_base}{}", &suffix[1..])
    } else {
        format!("{effective_base}{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use uuid::Uuid;

    use super::*;
    use crate::auth::store::{InMemoryAuthStore, NewAccount};

    async fn insert_username(store: &InMemoryAuthStore, username: &str) {
        store
            .create_account(NewAccount {
                id: Uuid::new_v4(),
                username: username.to_owned(),
                username_normalized: username.to_ascii_lowercase(),
                password_hash: "$argon2id$test".to_owned(),
                recovery_code_hash: "$argon2id$rec".to_owned(),
                device_fingerprint_hash: None,
                now: Utc::now(),
            })
            .await
            .expect("test username insert should succeed");
    }

    #[tokio::test]
    async fn suggestions_skip_taken_usernames_and_respect_max_length() {
        let store = InMemoryAuthStore::new();
        insert_username(&store, "Mehmet").await;
        insert_username(&store, "mehmet_101").await;
        insert_username(&store, "MEHMET_OKEY").await;

        let suggestions = suggest_available_usernames("Mehmet", &store, DEFAULT_SUGGESTION_COUNT)
            .await
            .expect("suggestions should succeed");

        assert_eq!(suggestions.len(), DEFAULT_SUGGESTION_COUNT);
        for suggestion in &suggestions {
            let validated = normalize_and_validate_username(suggestion)
                .expect("every suggestion must be a valid username");
            assert_ne!(validated.normalized, "mehmet");
            assert!(
                !store
                    .is_username_taken(&validated.normalized)
                    .await
                    .unwrap(),
                "suggestion `{suggestion}` must not be taken"
            );
        }
    }

    #[tokio::test]
    async fn suggestions_truncate_max_length_usernames_cleanly() {
        let store = InMemoryAuthStore::new();
        let long_name = "a".repeat(MAX_USERNAME_LEN);
        insert_username(&store, &long_name).await;

        let suggestions = suggest_available_usernames(&long_name, &store, DEFAULT_SUGGESTION_COUNT)
            .await
            .expect("suggestions for max-length username should succeed");

        assert_eq!(suggestions.len(), DEFAULT_SUGGESTION_COUNT);
        for suggestion in &suggestions {
            assert!(suggestion.len() <= MAX_USERNAME_LEN);
            assert!(normalize_and_validate_username(suggestion).is_ok());
        }
    }
}
