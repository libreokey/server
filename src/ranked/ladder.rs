//! Four independent ranked ladders covering Klasik and 101 Okey in Solo (`Tekli`) and
//! 2v2 Partnership (`Ortili`) modes.

use std::fmt;
use std::str::FromStr;

use libreokey_101::{FoldingMode, Okey101Config};
use libreokey_classic::ClassicConfig;
use libreokey_core::{PlayMode, VariantId};
use libreokey_protocol::TableRuleConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when parsing an unknown ranked ladder identifier.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "unknown ranked ladder '{0}' (expected one of: classic_solo, classic_partnership, okey101_solo, okey101_partnership)"
)]
pub struct ParseRankedLadderError(pub String);

/// One of the four independent competitive ranked ladders on a LibreOkey server.
///
/// String keys (`ladder_key`) match `ratings.ladder_key` and `matches.ladder_key` in
/// `migrations/0001_initial_schema.sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RankedLadder {
    /// Klasik (Düz) Okey — 4-player Solo (`Tekli`).
    ClassicSolo,
    /// Klasik (Düz) Okey — 2v2 Partnership (`Ortili`, supports solo and duo queue entries).
    ClassicPartnership,
    /// 101 Okey — 4-player Solo (`Tekli`).
    Okey101Solo,
    /// 101 Okey — 2v2 Partnership (`Ortili`, supports solo and duo queue entries).
    Okey101Partnership,
}

impl RankedLadder {
    /// All four ranked ladders in canonical display order.
    pub const ALL: [Self; 4] = [
        Self::ClassicSolo,
        Self::ClassicPartnership,
        Self::Okey101Solo,
        Self::Okey101Partnership,
    ];

    /// Stable database and API key matching `ratings.ladder_key` and `matches.ladder_key`.
    pub const fn ladder_key(self) -> &'static str {
        match self {
            Self::ClassicSolo => "classic_solo",
            Self::ClassicPartnership => "classic_partnership",
            Self::Okey101Solo => "okey101_solo",
            Self::Okey101Partnership => "okey101_partnership",
        }
    }

    /// Canonical Turkish display name for table names and client headers.
    pub const fn display_name_tr(self) -> &'static str {
        match self {
            Self::ClassicSolo => "Klasik Tekli",
            Self::ClassicPartnership => "Klasik Eşli",
            Self::Okey101Solo => "101 Tekli",
            Self::Okey101Partnership => "101 Eşli",
        }
    }

    /// Returns the Okey variant slug (`"classic"` or `"okey101"`) for this ladder.
    pub const fn variant_slug(self) -> &'static str {
        match self {
            Self::ClassicSolo | Self::ClassicPartnership => VariantId::CLASSIC,
            Self::Okey101Solo | Self::Okey101Partnership => VariantId::OKEY_101,
        }
    }

    /// Returns the typed [`VariantId`] for this ladder.
    pub fn variant_id(self) -> VariantId {
        VariantId::new(self.variant_slug()).expect("ranked ladder variant slug is always valid")
    }

    /// Returns the [`PlayMode`] (`Solo` or `Partnership`) for this ladder.
    pub const fn play_mode(self) -> PlayMode {
        match self {
            Self::ClassicSolo | Self::Okey101Solo => PlayMode::Solo,
            Self::ClassicPartnership | Self::Okey101Partnership => PlayMode::Partnership,
        }
    }

    /// Returns `true` if this ladder uses 2v2 Partnership (`Ortili`) seating.
    pub const fn is_partnership(self) -> bool {
        matches!(self.play_mode(), PlayMode::Partnership)
    }

    /// Returns `true` if pre-made Duo partner queue entries are permitted on this ladder.
    pub const fn allows_duo(self) -> bool {
        self.is_partnership()
    }

    /// Resolves a `(variant_id, PlayMode)` pair into the corresponding [`RankedLadder`], if any.
    pub fn from_variant_and_mode(variant_id: &str, play_mode: PlayMode) -> Option<Self> {
        match (variant_id, play_mode) {
            (VariantId::CLASSIC, PlayMode::Solo) => Some(Self::ClassicSolo),
            (VariantId::CLASSIC, PlayMode::Partnership) => Some(Self::ClassicPartnership),
            (VariantId::OKEY_101, PlayMode::Solo) => Some(Self::Okey101Solo),
            (VariantId::OKEY_101, PlayMode::Partnership) => Some(Self::Okey101Partnership),
            _ => None,
        }
    }

    /// Converts this ladder into the authoritative `(VariantId, PlayMode, TableRuleConfig)` tuple
    /// used when spawning a [`libreokey_protocol::TableKind::Ranked`] match in `MatchManager`.
    pub fn to_match_spec(self, turn_timeout_secs: u16) -> (VariantId, PlayMode, TableRuleConfig) {
        let variant_id = self.variant_id();
        let play_mode = self.play_mode();
        let rules = self.to_table_rules(turn_timeout_secs);
        (variant_id, play_mode, rules)
    }

    /// Builds the canonical [`TableRuleConfig`] for this ladder.
    ///
    /// Ranked tables never auto-fill empty seats with permanent AI bots (`fill_empty_with_ai = false`);
    /// AI only steps in temporarily if a seated human exceeds the disconnect grace window.
    pub fn to_table_rules(self, turn_timeout_secs: u16) -> TableRuleConfig {
        let mut rules = match self {
            Self::ClassicSolo => TableRuleConfig::classic(ClassicConfig::solo()),
            Self::ClassicPartnership => TableRuleConfig::classic(ClassicConfig::partnership()),
            Self::Okey101Solo => {
                TableRuleConfig::okey101(Okey101Config::solo(FoldingMode::NonFolding))
            }
            Self::Okey101Partnership => {
                TableRuleConfig::okey101(Okey101Config::partnership(FoldingMode::NonFolding))
            }
        };
        rules.fill_empty_with_ai = false;
        rules.turn_timeout_secs = turn_timeout_secs;
        rules
    }
}

impl fmt::Display for RankedLadder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.ladder_key())
    }
}

impl FromStr for RankedLadder {
    type Err = ParseRankedLadderError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "classic_solo" => Ok(Self::ClassicSolo),
            "classic_partnership" => Ok(Self::ClassicPartnership),
            "okey101_solo" => Ok(Self::Okey101Solo),
            "okey101_partnership" => Ok(Self::Okey101Partnership),
            _ => Err(ParseRankedLadderError(raw.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_ladders_roundtrip_keys_and_match_specs() {
        assert_eq!(RankedLadder::ALL.len(), 4);
        for ladder in RankedLadder::ALL {
            let parsed = RankedLadder::from_str(ladder.ladder_key()).unwrap();
            assert_eq!(parsed, ladder);
            assert_eq!(ladder.to_string(), ladder.ladder_key());

            let json = serde_json::to_string(&ladder).unwrap();
            assert_eq!(json, format!("\"{}\"", ladder.ladder_key()));
            let deserialized: RankedLadder = serde_json::from_str(&json).unwrap();
            assert_eq!(deserialized, ladder);

            let (variant, play_mode, rules) = ladder.to_match_spec(30);
            assert_eq!(variant, rules.variant_id);
            assert_eq!(play_mode, rules.play_mode);
            assert!(!rules.fill_empty_with_ai);
            assert_eq!(rules.turn_timeout_secs, 30);
            assert_eq!(
                RankedLadder::from_variant_and_mode(variant.as_str(), play_mode),
                Some(ladder)
            );
        }

        assert!(!RankedLadder::ClassicSolo.allows_duo());
        assert!(RankedLadder::ClassicPartnership.allows_duo());
        assert!(!RankedLadder::Okey101Solo.allows_duo());
        assert!(RankedLadder::Okey101Partnership.allows_duo());
        assert!(RankedLadder::from_str("unknown_ladder").is_err());
    }
}
