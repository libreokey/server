//! Deterministic SHA-256 Proof-of-Work verifier and solver for account registration.
//!
//! Proof-of-Work protects account registration from automated bot floods without requiring
//! email addresses or third-party CAPTCHAs.
//!
//! ## Wire Challenge Definition
//!
//! For a normalized lowercase username `username_normalized` and client-submitted `pow_nonce`:
//!
//! ```text
//! digest = SHA-256("libreokey:register_pow:v1:" || username_normalized || ":" || decimal(pow_nonce))
//! ```
//!
//! The nonce is valid if and only if `leading_zero_bits(digest) >= pow_difficulty`
//! (with `pow_difficulty == 0` disabling the check for local development and tests).

use sha2::{Digest, Sha256};

/// Domain separator prefix prepended to all registration Proof-of-Work digests.
pub const POW_DOMAIN_PREFIX: &str = "libreokey:register_pow:v1:";

/// Computes the 32-byte SHA-256 Proof-of-Work digest for `(username_normalized, pow_nonce)`.
pub fn pow_digest(username_normalized: &str, pow_nonce: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(POW_DOMAIN_PREFIX.as_bytes());
    hasher.update(username_normalized.as_bytes());
    hasher.update(b":");
    hasher.update(pow_nonce.to_string().as_bytes());
    hasher.finalize().into()
}

/// Counts the number of leading zero bits in a 256-bit digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut total = 0_u32;
    for &byte in digest {
        if byte == 0 {
            total += 8;
        } else {
            total += byte.leading_zeros();
            break;
        }
    }
    total
}

/// Verifies whether `pow_nonce` satisfies `difficulty` leading zero bits for `username_normalized`.
///
/// When `difficulty == 0`, Proof-of-Work is disabled and this function always returns `true`.
pub fn verify_pow(username_normalized: &str, pow_nonce: u64, difficulty: u8) -> bool {
    if difficulty == 0 {
        return true;
    }
    let digest = pow_digest(username_normalized, pow_nonce);
    leading_zero_bits(&digest) >= u32::from(difficulty)
}

/// Finds the lowest `pow_nonce` satisfying `difficulty` leading zero bits for `username_normalized`.
///
/// Intended for clients and automated integration tests. Accepts any raw username and
/// normalizes it via trimming and ASCII lowercasing so callers cannot accidentally solve
/// against unnormalized casing.
pub fn solve_pow(username: &str, difficulty: u8) -> u64 {
    if difficulty == 0 {
        return 0;
    }
    let normalized = username.trim().to_ascii_lowercase();
    for nonce in 0..=u64::MAX {
        if verify_pow(&normalized, nonce, difficulty) {
            return nonce;
        }
    }
    unreachable!("256-bit SHA-256 search space always finds a nonce for difficulty <= 32")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difficulty_zero_disables_pow_check() {
        assert!(verify_pow("alice", 0, 0));
        assert!(verify_pow("alice", 123_456, 0));
        assert_eq!(solve_pow("Alice", 0), 0);
    }

    #[test]
    fn solve_pow_produces_verifiable_nonce_for_normalized_username() {
        let difficulty = 12;
        let nonce = solve_pow("OkeyMaster", difficulty);
        assert!(verify_pow("okeymaster", nonce, difficulty));
        assert!(!verify_pow("otheruser", nonce, difficulty) || difficulty == 0);
    }

    #[test]
    fn leading_zero_bits_counts_correctly() {
        let mut digest = [0_u8; 32];
        assert_eq!(leading_zero_bits(&digest), 256);

        digest[0] = 0b0000_1000;
        assert_eq!(leading_zero_bits(&digest), 4);

        digest[0] = 0;
        digest[1] = 0b0010_0000;
        assert_eq!(leading_zero_bits(&digest), 10);
    }
}
