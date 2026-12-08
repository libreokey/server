//! Network prefix (`/24` IPv4, `/64` IPv6) normalization and device-fingerprint conflict checks.
//!
//! Rules enforced:
//! - IPv4 addresses are masked to their `/24` subnet (`a.b.c.0/24`).
//! - IPv6 addresses are masked to their `/64` prefix (`h0:h1:h2:h3::/64`), except IPv4-mapped
//!   IPv6 addresses (`::ffff:a.b.c.d`), which normalize to the equivalent IPv4 `/24` prefix so
//!   dual-stack clients on the same LAN cannot evade subnet checks.
//! - Same-network and same-device restrictions apply to [`TableKind::Ranked`] and
//!   [`TableKind::PublicCasual`] tables, and are intentionally **disabled** on
//!   [`TableKind::FriendTable`] rooms so friends and family sharing Wi-Fi can play together.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libreokey_protocol::{ErrorCode, ProtocolErrorPayload, TableKind};
use serde::{Deserialize, Serialize};

/// Canonical network prefix extracted from a client IP address (`/24` IPv4 or `/64` IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NetworkPrefix {
    /// IPv4 `/24` network block (`[oct0, oct1, oct2]`, representing `oct0.oct1.oct2.0/24`).
    Ipv4([u8; 3]),
    /// IPv6 `/64` network block (`[seg0, seg1, seg2, seg3]`, representing `seg0:seg1:seg2:seg3::/64`).
    Ipv6([u16; 4]),
}

impl NetworkPrefix {
    /// Masks `ip` into its canonical `/24` IPv4 or `/64` IPv6 [`NetworkPrefix`].
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized to IPv4 `/24` so dual-stack
    /// peers on the same LAN compare equal.
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                Self::Ipv4([a, b, c])
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let [a, b, c, _] = mapped.octets();
                    Self::Ipv4([a, b, c])
                } else {
                    let [s0, s1, s2, s3, _, _, _, _] = v6.segments();
                    Self::Ipv6([s0, s1, s2, s3])
                }
            }
        }
    }

    /// Formats this prefix as a PostgreSQL-compatible `CIDR` literal (e.g. `198.51.100.0/24` or
    /// `2001:db8:abcd:1234::/64`).
    pub fn to_cidr_string(self) -> String {
        match self {
            Self::Ipv4([a, b, c]) => format!("{}/24", Ipv4Addr::new(a, b, c, 0)),
            Self::Ipv6([s0, s1, s2, s3]) => {
                format!("{}/64", Ipv6Addr::new(s0, s1, s2, s3, 0, 0, 0, 0))
            }
        }
    }
}

impl fmt::Display for NetworkPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_cidr_string())
    }
}

/// Network prefix and hashed device fingerprint captured for a connected human player.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NetworkIdentity {
    /// Canonical `/24` IPv4 or `/64` IPv6 network prefix, if known.
    pub ip_prefix: Option<NetworkPrefix>,
    /// Normalized lowercase SHA-256 device fingerprint hash, if known.
    pub device_fingerprint_hash: Option<String>,
}

impl NetworkIdentity {
    /// Constructs a [`NetworkIdentity`] from an optional client IP and optional hashed device
    /// fingerprint, normalizing empty or whitespace-only fingerprint values to `None`.
    pub fn from_parts(client_ip: Option<IpAddr>, device_fingerprint_hash: Option<String>) -> Self {
        let normalized_fp = device_fingerprint_hash.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        });
        Self {
            ip_prefix: client_ip.map(NetworkPrefix::from_ip),
            device_fingerprint_hash: normalized_fp,
        }
    }

    /// Returns the PostgreSQL `CIDR` string for `ip_prefix`, if present.
    pub fn ip_prefix_cidr(&self) -> Option<String> {
        self.ip_prefix.map(NetworkPrefix::to_cidr_string)
    }
}

/// Reason why two players cannot be seated at the same ranked or public table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkConflict {
    /// Both players presented the same hashed device fingerprint.
    SameDevice,
    /// Both players share the same `/24` IPv4 or `/64` IPv6 network block.
    SameNetwork,
}

impl NetworkConflict {
    /// Returns the corresponding human-friendly [`ErrorCode`] from `libreokey-protocol`.
    pub const fn error_code(self) -> ErrorCode {
        match self {
            Self::SameDevice => ErrorCode::SameDeviceRankedRestricted,
            Self::SameNetwork => ErrorCode::SameNetworkRankedRestricted,
        }
    }

    /// Builds a localized [`ProtocolErrorPayload`] with canonical `i18n_key` and Turkish/English
    /// human-friendly fallback messages.
    pub fn to_protocol_error(self) -> ProtocolErrorPayload {
        ProtocolErrorPayload::from_code(self.error_code())
    }
}

/// Returns `true` if `kind` enforces same-network (`/24` / `/64`) and same-device seating checks.
///
/// Private [`TableKind::FriendTable`] rooms explicitly bypass this restriction so friends and
/// family on the same Wi-Fi/LAN can play together freely.
pub const fn table_kind_enforces_network_guard(kind: TableKind) -> bool {
    match kind {
        TableKind::FriendTable => false,
        TableKind::PublicCasual | TableKind::Ranked => true,
    }
}

/// Checks whether two [`NetworkIdentity`] values share the same device fingerprint or network
/// prefix (`/24` IPv4 or `/64` IPv6).
///
/// Device fingerprint collision takes precedence over network prefix collision so clients receive
/// the most specific human-friendly explanation.
pub fn detect_pair_conflict(a: &NetworkIdentity, b: &NetworkIdentity) -> Option<NetworkConflict> {
    if let (Some(fp_a), Some(fp_b)) = (&a.device_fingerprint_hash, &b.device_fingerprint_hash)
        && fp_a == fp_b
    {
        return Some(NetworkConflict::SameDevice);
    }

    if let (Some(net_a), Some(net_b)) = (a.ip_prefix, b.ip_prefix)
        && net_a == net_b
    {
        return Some(NetworkConflict::SameNetwork);
    }

    None
}

/// Checks whether `incoming` conflicts with any already-seated identity in `existing`.
///
/// Prioritizes [`NetworkConflict::SameDevice`] if any existing seat shares the device fingerprint,
/// falling back to [`NetworkConflict::SameNetwork`] if any shares the `/24` or `/64` block.
pub fn detect_incoming_conflict<'a>(
    incoming: &NetworkIdentity,
    existing: impl IntoIterator<Item = &'a NetworkIdentity>,
) -> Option<NetworkConflict> {
    let mut found_network_conflict = false;
    for seated in existing {
        match detect_pair_conflict(incoming, seated) {
            Some(NetworkConflict::SameDevice) => return Some(NetworkConflict::SameDevice),
            Some(NetworkConflict::SameNetwork) => found_network_conflict = true,
            None => {}
        }
    }
    found_network_conflict.then_some(NetworkConflict::SameNetwork)
}

/// Checks every unordered pair in `identities` for same-device or same-network conflicts.
pub fn detect_group_conflict(identities: &[NetworkIdentity]) -> Option<NetworkConflict> {
    let mut found_network_conflict = false;
    for i in 0..identities.len() {
        for j in (i + 1)..identities.len() {
            match detect_pair_conflict(&identities[i], &identities[j]) {
                Some(NetworkConflict::SameDevice) => return Some(NetworkConflict::SameDevice),
                Some(NetworkConflict::SameNetwork) => found_network_conflict = true,
                None => {}
            }
        }
    }
    found_network_conflict.then_some(NetworkConflict::SameNetwork)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn ipv4_normalizes_to_slash_24_prefix() {
        let a = NetworkPrefix::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)));
        let b = NetworkPrefix::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 244)));
        let c = NetworkPrefix::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 12)));

        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.to_cidr_string(), "198.51.100.0/24");
    }

    #[test]
    fn ipv6_normalizes_to_slash_64_and_unwraps_ipv4_mapped() {
        let v6_a = NetworkPrefix::from_ip(IpAddr::V6(
            "2001:db8:abcd:0012:1111:2222:3333:4444"
                .parse::<Ipv6Addr>()
                .unwrap(),
        ));
        let v6_b = NetworkPrefix::from_ip(IpAddr::V6(
            "2001:db8:abcd:0012:aaaa:bbbb:cccc:dddd"
                .parse::<Ipv6Addr>()
                .unwrap(),
        ));
        let v6_other = NetworkPrefix::from_ip(IpAddr::V6(
            "2001:db8:abcd:0013::1".parse::<Ipv6Addr>().unwrap(),
        ));

        assert_eq!(v6_a, v6_b);
        assert_ne!(v6_a, v6_other);
        assert_eq!(v6_a.to_cidr_string(), "2001:db8:abcd:12::/64");

        // IPv4-mapped IPv6 must match the same IPv4 /24 prefix.
        let v4 = NetworkPrefix::from_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        let mapped = NetworkPrefix::from_ip(IpAddr::V6(
            "::ffff:203.0.113.99".parse::<Ipv6Addr>().unwrap(),
        ));
        assert_eq!(v4, mapped);
        assert_eq!(mapped.to_cidr_string(), "203.0.113.0/24");
    }

    #[test]
    fn device_conflict_beats_network_conflict_and_produces_localized_errors() {
        let host = NetworkIdentity::from_parts(
            Some("198.51.100.10".parse().unwrap()),
            Some("ABCDEF012345".to_owned()),
        );
        let same_net = NetworkIdentity::from_parts(
            Some("198.51.100.99".parse().unwrap()),
            Some("999999999999".to_owned()),
        );
        let same_device = NetworkIdentity::from_parts(
            Some("203.0.113.5".parse().unwrap()),
            Some("abcdef012345".to_owned()),
        );

        assert_eq!(
            detect_pair_conflict(&host, &same_net),
            Some(NetworkConflict::SameNetwork)
        );
        let net_err = NetworkConflict::SameNetwork.to_protocol_error();
        assert_eq!(net_err.code, ErrorCode::SameNetworkRankedRestricted);
        assert_eq!(
            net_err.fallback_tr,
            "Aynı ağdaki oyuncular sıralamalı masalarda birlikte oynayamaz"
        );

        assert_eq!(
            detect_pair_conflict(&host, &same_device),
            Some(NetworkConflict::SameDevice)
        );
        let dev_err = NetworkConflict::SameDevice.to_protocol_error();
        assert_eq!(dev_err.code, ErrorCode::SameDeviceRankedRestricted);
        assert_eq!(
            dev_err.fallback_tr,
            "Aynı cihazdaki hesaplar sıralamalı masalarda birlikte oynayamaz"
        );
    }

    #[test]
    fn friend_table_bypasses_network_guard_while_public_and_ranked_enforce() {
        assert!(!table_kind_enforces_network_guard(TableKind::FriendTable));
        assert!(table_kind_enforces_network_guard(TableKind::PublicCasual));
        assert!(table_kind_enforces_network_guard(TableKind::Ranked));
    }
}
