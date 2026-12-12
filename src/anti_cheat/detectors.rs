//! Pure, deterministic bot & statistical anomaly detectors feeding the Shadow Queue pipeline.
//!
//! Covers every server-side anti-cheat signal defined by `libreokey-telemetry`:
//! - **Move timing variance** (`LowTimingVariance`): robotic near-zero `stddev_ms` or burst of
//!   sub-250ms automated reactions
//! - **24-hour continuous play** (`ContinuousPlayDuration`): marathon sessions without human breaks
//! - **Desktop pointer linearity** (`DesktopLinearityAnomaly`): near-`1.0` straightness, low
//!   curvature entropy, constant velocity CV, and zero-jitter cursor strokes
//! - **Mobile touch spatial & temporal entropy** (`MobileTouchEntropyAnomaly`): autoclicker
//!   repeated coordinates, low 2D grid entropy, and rigid inter-tap cadence
//! - **Win-rate & rapid round-finish outliers** (`WinRateOrFinishAnomaly`): statistically extreme
//!   win rates or impossibly fast average turns-to-win over sufficient non-friend match volume
//! - **Server CSPRNG health monitoring** (`RngHealthAnomaly`): sliding-window Pearson chi-square
//!   uniformity checks across dealt indicator colors (`df = 3`) and tile numbers (`df = 12`)

use std::collections::{BTreeMap, HashMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use libreokey_101::Okey101Event;
use libreokey_classic::ClassicEvent;
use libreokey_core::{Indicator, TileColor, TileKind, TileNumber};
use libreokey_protocol::{AccountId, TableId};
use libreokey_telemetry::{
    AntiCheatEvent, AntiCheatSeverity, AntiCheatSignalKind, ClientInputSummary,
    DesktopPointerSummary, MobileTouchSummary, MoveTimingSummary, OnlineMatchTelemetryBatch,
};
use uuid::Uuid;

use crate::achievements::CompletedRoundSnapshot;
use crate::config::BotAnomalyConfig;

/// Maximum per-account match outcomes retained in the rolling [`WinAndFinishTracker`] window.
const MAX_WIN_TRACKER_HISTORY: usize = 50;

/// Converts a UTC timestamp into non-negative Unix epoch milliseconds.
pub fn datetime_to_unix_ms(ts: DateTime<Utc>) -> u64 {
    u64::try_from(ts.timestamp_millis()).unwrap_or(0)
}

/// Converts a [`Uuid`] into a validated [`AccountId`].
pub fn uuid_to_account_id(id: Uuid) -> AccountId {
    AccountId::new(id.to_string()).expect("UUID string is always a valid AccountId")
}

/// Evaluates an [`OnlineMatchTelemetryBatch`] against timing and platform-specific kinematic
/// thresholds, returning zero or more validated [`AntiCheatEvent`] detections.
pub fn evaluate_telemetry_batch(
    account_id: Uuid,
    batch: &OnlineMatchTelemetryBatch,
    cfg: &BotAnomalyConfig,
    now_ms: u64,
) -> Vec<AntiCheatEvent> {
    if !cfg.enabled {
        return Vec::new();
    }

    let mut events = Vec::new();
    if let Some(ev) = evaluate_timing_summary(
        account_id,
        Some(batch.table_id.clone()),
        Some(batch.match_id.clone()),
        &batch.timing,
        cfg,
        now_ms,
    ) {
        events.push(ev);
    }

    if let Some(ev) = evaluate_input_summary(
        account_id,
        Some(batch.table_id.clone()),
        Some(batch.match_id.clone()),
        &batch.input,
        cfg,
        now_ms,
    ) {
        events.push(ev);
    }

    events
}

/// Evaluates move think-time distribution for robotic low variance or excessive fast reactions.
pub fn evaluate_timing_summary(
    account_id: Uuid,
    table_id: Option<TableId>,
    match_id: Option<String>,
    timing: &MoveTimingSummary,
    cfg: &BotAnomalyConfig,
    now_ms: u64,
) -> Option<AntiCheatEvent> {
    if !cfg.enabled || timing.sample_count < cfg.min_timing_samples {
        return None;
    }

    let fast_ratio = f64::from(timing.sub_threshold_fast_moves) / f64::from(timing.sample_count);
    let low_stddev = timing.stddev_ms < cfg.min_timing_stddev_ms;
    let excessive_fast = fast_ratio >= cfg.max_fast_move_ratio;

    if !low_stddev && !excessive_fast {
        return None;
    }

    let stddev_severity = if low_stddev {
        (1.0 - (timing.stddev_ms / cfg.min_timing_stddev_ms)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let fast_severity = if excessive_fast {
        ((fast_ratio - cfg.max_fast_move_ratio) / (1.0 - cfg.max_fast_move_ratio).max(1e-6))
            .clamp(0.0, 1.0)
    } else {
        0.0
    };

    let (severity, confidence, trust_delta) = if low_stddev && excessive_fast {
        (
            AntiCheatSeverity::High,
            (0.75 + 0.25 * stddev_severity.max(fast_severity)).clamp(0.0, 1.0),
            -30.0,
        )
    } else if low_stddev && timing.stddev_ms <= cfg.min_timing_stddev_ms * 0.25 {
        (
            AntiCheatSeverity::High,
            (0.70 + 0.25 * stddev_severity).clamp(0.0, 1.0),
            -25.0,
        )
    } else {
        (
            AntiCheatSeverity::Medium,
            (0.55 + 0.30 * stddev_severity.max(fast_severity)).clamp(0.0, 1.0),
            -18.0,
        )
    };

    let mut metrics = BTreeMap::new();
    metrics.insert("sample_count".to_owned(), f64::from(timing.sample_count));
    metrics.insert("stddev_ms".to_owned(), timing.stddev_ms);
    metrics.insert("mean_ms".to_owned(), timing.mean_ms);
    metrics.insert("fast_move_ratio".to_owned(), fast_ratio);
    metrics.insert("threshold_stddev_ms".to_owned(), cfg.min_timing_stddev_ms);

    Some(AntiCheatEvent {
        event_id: format!("evt-{}", Uuid::new_v4()),
        account_id: uuid_to_account_id(account_id),
        match_id,
        table_id,
        kind: AntiCheatSignalKind::LowTimingVariance,
        severity,
        confidence,
        trust_delta,
        occurred_at_ms: now_ms,
        metrics,
    })
}

/// Evaluates platform-specific desktop pointer or mobile touch summaries for bot/autoclicker patterns.
pub fn evaluate_input_summary(
    account_id: Uuid,
    table_id: Option<TableId>,
    match_id: Option<String>,
    input: &ClientInputSummary,
    cfg: &BotAnomalyConfig,
    now_ms: u64,
) -> Option<AntiCheatEvent> {
    if !cfg.enabled {
        return None;
    }

    match input {
        ClientInputSummary::Desktop(summary) => {
            evaluate_desktop_summary(account_id, table_id, match_id, summary, cfg, now_ms)
        }
        ClientInputSummary::Mobile(summary) => {
            evaluate_mobile_summary(account_id, table_id, match_id, summary, cfg, now_ms)
        }
    }
}

fn evaluate_desktop_summary(
    account_id: Uuid,
    table_id: Option<TableId>,
    match_id: Option<String>,
    summary: &DesktopPointerSummary,
    cfg: &BotAnomalyConfig,
    now_ms: u64,
) -> Option<AntiCheatEvent> {
    if summary.stroke_count < cfg.min_desktop_strokes {
        return None;
    }

    let linear_hit = summary.mean_straightness_ratio >= cfg.desktop_straightness_threshold;
    let low_curvature_hit = summary.mean_curvature_entropy <= cfg.desktop_min_curvature_entropy;
    let constant_speed_hit = summary.mean_velocity_cv <= cfg.desktop_max_velocity_cv;
    let zero_jitter_hit = summary.zero_jitter_stroke_ratio >= cfg.desktop_zero_jitter_threshold;

    let hit_count = u32::from(linear_hit)
        + u32::from(low_curvature_hit)
        + u32::from(constant_speed_hit)
        + u32::from(zero_jitter_hit);

    if hit_count < 2 {
        return None;
    }

    let (severity, confidence, trust_delta) = match hit_count {
        4 => (AntiCheatSeverity::Critical, 0.95, -35.0),
        3 => (AntiCheatSeverity::High, 0.85, -28.0),
        _ => (AntiCheatSeverity::Medium, 0.68, -20.0),
    };

    let mut metrics = BTreeMap::new();
    metrics.insert("stroke_count".to_owned(), f64::from(summary.stroke_count));
    metrics.insert(
        "mean_straightness_ratio".to_owned(),
        summary.mean_straightness_ratio,
    );
    metrics.insert(
        "mean_curvature_entropy".to_owned(),
        summary.mean_curvature_entropy,
    );
    metrics.insert("mean_velocity_cv".to_owned(), summary.mean_velocity_cv);
    metrics.insert(
        "zero_jitter_stroke_ratio".to_owned(),
        summary.zero_jitter_stroke_ratio,
    );
    metrics.insert("indicator_hits".to_owned(), f64::from(hit_count));

    Some(AntiCheatEvent {
        event_id: format!("evt-{}", Uuid::new_v4()),
        account_id: uuid_to_account_id(account_id),
        match_id,
        table_id,
        kind: AntiCheatSignalKind::DesktopLinearityAnomaly,
        severity,
        confidence,
        trust_delta,
        occurred_at_ms: now_ms,
        metrics,
    })
}

fn evaluate_mobile_summary(
    account_id: Uuid,
    table_id: Option<TableId>,
    match_id: Option<String>,
    summary: &MobileTouchSummary,
    cfg: &BotAnomalyConfig,
    now_ms: u64,
) -> Option<AntiCheatEvent> {
    if summary.tap_count < cfg.min_mobile_taps {
        return None;
    }

    let low_spatial_hit = summary.spatial_entropy_bits <= cfg.mobile_min_spatial_entropy;
    let exact_repeat_hit = summary.exact_repeat_coord_ratio >= cfg.mobile_max_exact_repeat_ratio;
    let rigid_cadence_hit =
        summary.inter_tap_interval_stddev_ms <= cfg.mobile_min_inter_tap_stddev_ms;
    let low_tap_entropy_hit = summary.inter_tap_entropy_bits <= 0.35;

    let hit_count = u32::from(low_spatial_hit)
        + u32::from(exact_repeat_hit)
        + u32::from(rigid_cadence_hit)
        + u32::from(low_tap_entropy_hit);

    let extreme_repeat = summary.exact_repeat_coord_ratio >= 0.90;
    if hit_count < 2 && !extreme_repeat {
        return None;
    }

    let (severity, confidence, trust_delta) = match hit_count {
        4 => (AntiCheatSeverity::Critical, 0.95, -35.0),
        3 => (AntiCheatSeverity::High, 0.85, -28.0),
        _ => (AntiCheatSeverity::Medium, 0.70, -20.0),
    };

    let mut metrics = BTreeMap::new();
    metrics.insert("tap_count".to_owned(), f64::from(summary.tap_count));
    metrics.insert(
        "spatial_entropy_bits".to_owned(),
        summary.spatial_entropy_bits,
    );
    metrics.insert(
        "exact_repeat_coord_ratio".to_owned(),
        summary.exact_repeat_coord_ratio,
    );
    metrics.insert(
        "inter_tap_interval_stddev_ms".to_owned(),
        summary.inter_tap_interval_stddev_ms,
    );
    metrics.insert(
        "inter_tap_entropy_bits".to_owned(),
        summary.inter_tap_entropy_bits,
    );
    metrics.insert("indicator_hits".to_owned(), f64::from(hit_count));

    Some(AntiCheatEvent {
        event_id: format!("evt-{}", Uuid::new_v4()),
        account_id: uuid_to_account_id(account_id),
        match_id,
        table_id,
        kind: AntiCheatSignalKind::MobileTouchEntropyAnomaly,
        severity,
        confidence,
        trust_delta,
        occurred_at_ms: now_ms,
        metrics,
    })
}

/// Evaluates an account's continuous play window at `now`.
///
/// If the player was idle for at least `cfg.continuous_play_break_mins`, the active session window
/// resets cleanly to `now`. Otherwise, once continuous play reaches or exceeds
/// `cfg.continuous_play_max_hours` (default 24h), emits a
/// [`AntiCheatSignalKind::ContinuousPlayDuration`] event.
pub fn evaluate_continuous_play(
    account_id: Uuid,
    table_id: Option<TableId>,
    match_id: Option<String>,
    session_window_started_at: Option<DateTime<Utc>>,
    last_activity_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    cfg: &BotAnomalyConfig,
) -> (DateTime<Utc>, Option<AntiCheatEvent>) {
    let break_threshold = Duration::minutes(i64::from(cfg.continuous_play_break_mins));
    let window_start = match (session_window_started_at, last_activity_at) {
        (Some(start), Some(last)) if now >= last && (now - last) < break_threshold => start,
        _ => now,
    };

    if !cfg.enabled {
        return (window_start, None);
    }

    let elapsed = now - window_start;
    let max_duration = Duration::hours(i64::from(cfg.continuous_play_max_hours));
    if elapsed < max_duration {
        return (window_start, None);
    }

    let continuous_hours = (elapsed.num_seconds() as f64) / 3600.0;
    let max_hours = f64::from(cfg.continuous_play_max_hours);
    let (severity, trust_delta) = if continuous_hours >= max_hours * 1.25 {
        (AntiCheatSeverity::Critical, -40.0)
    } else {
        (AntiCheatSeverity::High, -30.0)
    };

    let mut metrics = BTreeMap::new();
    metrics.insert("continuous_hours".to_owned(), continuous_hours);
    metrics.insert("max_hours".to_owned(), max_hours);

    let event = AntiCheatEvent {
        event_id: format!("evt-{}", Uuid::new_v4()),
        account_id: uuid_to_account_id(account_id),
        match_id,
        table_id,
        kind: AntiCheatSignalKind::ContinuousPlayDuration,
        severity,
        confidence: (0.80 + 0.20 * ((continuous_hours - max_hours) / max_hours).clamp(0.0, 1.0))
            .clamp(0.0, 1.0),
        trust_delta,
        occurred_at_ms: datetime_to_unix_ms(now),
        metrics,
    };

    (window_start, Some(event))
}

#[derive(Debug, Clone, Copy)]
struct MatchOutcomeSample {
    won: bool,
    round_turns: u32,
}

/// Rolling per-account tracker detecting extreme win-rate outliers and impossibly fast finishes.
#[derive(Debug, Default)]
pub struct WinAndFinishTracker {
    history: HashMap<Uuid, VecDeque<MatchOutcomeSample>>,
}

impl WinAndFinishTracker {
    /// Creates an empty [`WinAndFinishTracker`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a completed non-friend round outcome for `account_id` and evaluates whether the
    /// account's rolling win rate or winning turn count exceeds anomaly thresholds.
    #[allow(clippy::too_many_arguments)]
    pub fn record_outcome(
        &mut self,
        account_id: Uuid,
        table_id: Option<TableId>,
        match_id: Option<String>,
        won: bool,
        round_turns: u32,
        cfg: &BotAnomalyConfig,
        now_ms: u64,
    ) -> Option<AntiCheatEvent> {
        let queue = self.history.entry(account_id).or_default();
        if queue.len() >= MAX_WIN_TRACKER_HISTORY {
            queue.pop_front();
        }
        queue.push_back(MatchOutcomeSample { won, round_turns });

        if !cfg.enabled {
            return None;
        }

        let total = u32::try_from(queue.len()).unwrap_or(u32::MAX);
        let mut wins = 0_u32;
        let mut win_turns_sum = 0_u64;
        for sample in queue.iter() {
            if sample.won {
                wins = wins.saturating_add(1);
                win_turns_sum = win_turns_sum.saturating_add(u64::from(sample.round_turns));
            }
        }

        let win_rate = f64::from(wins) / f64::from(total.max(1));
        let avg_win_turns = if wins > 0 {
            (win_turns_sum as f64) / f64::from(wins)
        } else {
            f64::INFINITY
        };

        let win_rate_anomaly =
            total >= cfg.win_rate_min_matches && win_rate >= cfg.win_rate_anomaly_threshold;
        let fast_finish_anomaly =
            wins >= cfg.fast_finish_min_wins && avg_win_turns <= cfg.fast_finish_max_avg_turns;

        if !win_rate_anomaly && !fast_finish_anomaly {
            return None;
        }

        let (severity, confidence, trust_delta) = if win_rate_anomaly && fast_finish_anomaly {
            (AntiCheatSeverity::Critical, 0.92, -35.0)
        } else {
            (AntiCheatSeverity::High, 0.80, -25.0)
        };

        let mut metrics = BTreeMap::new();
        metrics.insert("sample_matches".to_owned(), f64::from(total));
        metrics.insert("wins".to_owned(), f64::from(wins));
        metrics.insert("win_rate".to_owned(), win_rate);
        if avg_win_turns.is_finite() {
            metrics.insert("avg_win_turns".to_owned(), avg_win_turns);
        }

        Some(AntiCheatEvent {
            event_id: format!("evt-{}", Uuid::new_v4()),
            account_id: uuid_to_account_id(account_id),
            match_id,
            table_id,
            kind: AntiCheatSignalKind::WinRateOrFinishAnomaly,
            severity,
            confidence,
            trust_delta,
            occurred_at_ms: now_ms,
            metrics,
        })
    }
}

/// Statistical health snapshot produced by [`RngHealthMonitor`].
#[derive(Debug, Clone, PartialEq)]
pub struct RngHealthReport {
    /// `true` when the sample window is either still warming up or passes uniformity tests.
    pub healthy: bool,
    /// Number of dealt indicator tiles currently inside the sliding window.
    pub sample_deals: u32,
    /// Configured minimum deals required before chi-square alarms can trigger.
    pub window_size: u32,
    /// Pearson chi-square statistic across the 4 tile colors (`df = 3`).
    pub color_chi_square: f64,
    /// Pearson chi-square statistic across the 13 tile numbers (`df = 12`).
    pub number_chi_square: f64,
}

/// Sliding-window server CSPRNG uniformity monitor auditing dealt round indicator tiles.
///
/// Evaluates Pearson chi-square goodness-of-fit against uniform distributions over the 4 Okey
/// colors (`df = 3`) and 13 tile numbers (`df = 12`). Any sustained statistical drift raises an
/// operational [`AntiCheatSignalKind::RngHealthAnomaly`] alert without penalizing players.
#[derive(Debug, Clone)]
pub struct RngHealthMonitor {
    window_size: usize,
    color_critical: f64,
    number_critical: f64,
    deals: VecDeque<(usize, usize)>,
    color_counts: [u32; 4],
    number_counts: [u32; 13],
}

impl RngHealthMonitor {
    /// Creates a new [`RngHealthMonitor`] configured from [`BotAnomalyConfig`].
    pub fn from_config(cfg: &BotAnomalyConfig) -> Self {
        Self {
            window_size: usize::try_from(cfg.rng_health_window_deals.max(1)).unwrap_or(100),
            color_critical: cfg.rng_color_chi_square_critical,
            number_critical: cfg.rng_number_chi_square_critical,
            deals: VecDeque::new(),
            color_counts: [0; 4],
            number_counts: [0; 13],
        }
    }

    /// Records a dealt round [`Indicator`] tile and returns the updated [`RngHealthReport`].
    pub fn record_indicator(&mut self, indicator: Indicator) -> RngHealthReport {
        if let TileKind::Numbered(face) = indicator.tile().kind() {
            let color_idx = color_index(face.color);
            let num_idx = number_index(face.number);
            if self.deals.len() >= self.window_size
                && let Some((old_c, old_n)) = self.deals.pop_front()
            {
                self.color_counts[old_c] = self.color_counts[old_c].saturating_sub(1);
                self.number_counts[old_n] = self.number_counts[old_n].saturating_sub(1);
            }
            self.deals.push_back((color_idx, num_idx));
            self.color_counts[color_idx] = self.color_counts[color_idx].saturating_add(1);
            self.number_counts[num_idx] = self.number_counts[num_idx].saturating_add(1);
        }
        self.report()
    }

    /// Computes the current [`RngHealthReport`] over the active sliding window.
    pub fn report(&self) -> RngHealthReport {
        let sample_deals = u32::try_from(self.deals.len()).unwrap_or(u32::MAX);
        let window_size = u32::try_from(self.window_size).unwrap_or(u32::MAX);
        if sample_deals == 0 {
            return RngHealthReport {
                healthy: true,
                sample_deals: 0,
                window_size,
                color_chi_square: 0.0,
                number_chi_square: 0.0,
            };
        }

        let n = f64::from(sample_deals);
        let color_chi_square = pearson_chi_square(&self.color_counts, n / 4.0);
        let number_chi_square = pearson_chi_square(&self.number_counts, n / 13.0);

        let healthy = sample_deals < window_size
            || (color_chi_square <= self.color_critical
                && number_chi_square <= self.number_critical);

        RngHealthReport {
            healthy,
            sample_deals,
            window_size,
            color_chi_square,
            number_chi_square,
        }
    }

    /// Builds a validated [`AntiCheatEvent`] of kind [`AntiCheatSignalKind::RngHealthAnomaly`]
    /// when `report.healthy == false`.
    ///
    /// Note that `trust_delta` is strictly `0.0` because RNG health drift is a server integrity
    /// diagnostic rather than player misconduct.
    pub fn build_anomaly_event(
        report: &RngHealthReport,
        account_id: Uuid,
        table_id: Option<TableId>,
        match_id: Option<String>,
        now_ms: u64,
    ) -> Option<AntiCheatEvent> {
        if report.healthy {
            return None;
        }
        let mut metrics = BTreeMap::new();
        metrics.insert("sample_deals".to_owned(), f64::from(report.sample_deals));
        metrics.insert("color_chi_square".to_owned(), report.color_chi_square);
        metrics.insert("number_chi_square".to_owned(), report.number_chi_square);

        Some(AntiCheatEvent {
            event_id: format!("evt-{}", Uuid::new_v4()),
            account_id: uuid_to_account_id(account_id),
            match_id,
            table_id,
            kind: AntiCheatSignalKind::RngHealthAnomaly,
            severity: AntiCheatSeverity::Critical,
            confidence: 0.99,
            trust_delta: 0.0,
            occurred_at_ms: now_ms,
            metrics,
        })
    }
}

/// Extracts the dealt [`Indicator`] and total turn/discard count from a completed round snapshot.
pub fn extract_round_indicator_and_turns(
    round: &CompletedRoundSnapshot,
) -> (Option<Indicator>, u32) {
    match round {
        CompletedRoundSnapshot::Classic { events, .. } => {
            let mut indicator = None;
            let mut discards = 0_u32;
            for event in events {
                match event {
                    ClassicEvent::RoundStarted { indicator: ind, .. } => indicator = Some(*ind),
                    ClassicEvent::TileDiscarded { .. } => discards = discards.saturating_add(1),
                    _ => {}
                }
            }
            (indicator, discards)
        }
        CompletedRoundSnapshot::Okey101 { events, .. } => {
            let mut indicator = None;
            let mut discards = 0_u32;
            for event in events {
                match event {
                    Okey101Event::RoundStarted { indicator: ind, .. } => indicator = Some(*ind),
                    Okey101Event::TileDiscarded { .. } => discards = discards.saturating_add(1),
                    _ => {}
                }
            }
            (indicator, discards)
        }
    }
}

fn color_index(color: TileColor) -> usize {
    match color {
        TileColor::Red => 0,
        TileColor::Yellow => 1,
        TileColor::Blue => 2,
        TileColor::Black => 3,
    }
}

fn number_index(number: TileNumber) -> usize {
    usize::from(number.value().saturating_sub(1)).min(12)
}

fn pearson_chi_square(counts: &[u32], expected: f64) -> f64 {
    if expected <= 0.0 {
        return 0.0;
    }
    counts
        .iter()
        .map(|&observed| {
            let diff = f64::from(observed) - expected;
            (diff * diff) / expected
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use libreokey_core::{GameRng, SeededRng, Tile, TileId};

    use super::*;

    fn default_cfg() -> BotAnomalyConfig {
        BotAnomalyConfig::default()
    }

    #[test]
    fn timing_detector_separates_human_cadence_from_robotic_variance() {
        let cfg = default_cfg();
        let account = Uuid::new_v4();

        let human = MoveTimingSummary {
            sample_count: 15,
            min_ms: 420,
            max_ms: 6800,
            mean_ms: 2150.0,
            stddev_ms: 1450.0,
            p50_ms: 1900,
            p95_ms: 5400,
            sub_threshold_fast_moves: 0,
        };
        assert!(
            evaluate_timing_summary(account, None, None, &human, &cfg, 1_000).is_none(),
            "natural human think-time variance must not trigger"
        );

        let bot = MoveTimingSummary {
            sample_count: 15,
            min_ms: 148,
            max_ms: 155,
            mean_ms: 151.0,
            stddev_ms: 2.1,
            p50_ms: 151,
            p95_ms: 154,
            sub_threshold_fast_moves: 15,
        };
        let event = evaluate_timing_summary(account, None, None, &bot, &cfg, 1_000)
            .expect("robotic timing must trigger LowTimingVariance");
        assert_eq!(event.kind, AntiCheatSignalKind::LowTimingVariance);
        assert_eq!(event.severity, AntiCheatSeverity::High);
        assert!(event.trust_delta < 0.0);
        assert!(event.validate().is_ok());
    }

    #[test]
    fn desktop_detector_flags_linear_constant_speed_zero_jitter_macros() {
        let cfg = default_cfg();
        let account = Uuid::new_v4();

        let human = ClientInputSummary::Desktop(DesktopPointerSummary {
            stroke_count: 12,
            mean_straightness_ratio: 0.89,
            mean_curvature_entropy: 1.9,
            mean_velocity_cv: 0.42,
            zero_jitter_stroke_ratio: 0.0,
        });
        assert!(evaluate_input_summary(account, None, None, &human, &cfg, 2_000).is_none());

        let macro_bot = ClientInputSummary::Desktop(DesktopPointerSummary {
            stroke_count: 12,
            mean_straightness_ratio: 0.999,
            mean_curvature_entropy: 0.0,
            mean_velocity_cv: 0.01,
            zero_jitter_stroke_ratio: 1.0,
        });
        let event = evaluate_input_summary(account, None, None, &macro_bot, &cfg, 2_000)
            .expect("bot pointer trajectory must trigger DesktopLinearityAnomaly");
        assert_eq!(event.kind, AntiCheatSignalKind::DesktopLinearityAnomaly);
        assert_eq!(event.severity, AntiCheatSeverity::Critical);
        assert!(event.trust_delta < 0.0);
        assert!(event.validate().is_ok());
    }

    #[test]
    fn mobile_detector_flags_autoclicker_zero_entropy_taps() {
        let cfg = default_cfg();
        let account = Uuid::new_v4();

        let human = ClientInputSummary::Mobile(MobileTouchSummary {
            tap_count: 16,
            spatial_entropy_bits: 3.4,
            inter_tap_interval_mean_ms: 1400.0,
            inter_tap_interval_stddev_ms: 480.0,
            inter_tap_entropy_bits: 2.6,
            contact_duration_mean_ms: 92.0,
            contact_duration_stddev_ms: 21.0,
            exact_repeat_coord_ratio: 0.05,
        });
        assert!(evaluate_input_summary(account, None, None, &human, &cfg, 3_000).is_none());

        let autoclicker = ClientInputSummary::Mobile(MobileTouchSummary {
            tap_count: 16,
            spatial_entropy_bits: 0.0,
            inter_tap_interval_mean_ms: 500.0,
            inter_tap_interval_stddev_ms: 1.5,
            inter_tap_entropy_bits: 0.0,
            contact_duration_mean_ms: 20.0,
            contact_duration_stddev_ms: 0.0,
            exact_repeat_coord_ratio: 1.0,
        });
        let event = evaluate_input_summary(account, None, None, &autoclicker, &cfg, 3_000)
            .expect("autoclicker digest must trigger MobileTouchEntropyAnomaly");
        assert_eq!(event.kind, AntiCheatSignalKind::MobileTouchEntropyAnomaly);
        assert_eq!(event.severity, AntiCheatSeverity::Critical);
        assert!(event.validate().is_ok());
    }

    #[test]
    fn continuous_play_triggers_at_24h_and_resets_after_break() {
        let cfg = default_cfg();
        let account = Uuid::new_v4();
        let t0 = Utc::now();

        let (start, ev0) = evaluate_continuous_play(account, None, None, None, None, t0, &cfg);
        assert_eq!(start, t0);
        assert!(ev0.is_none());

        // Continuous play up to 24h without a 30-min break triggers detection.
        let t_23h45m = t0 + Duration::hours(23) + Duration::minutes(45);
        let t_24h = t0 + Duration::hours(24);
        let (start2, ev_24h) = evaluate_continuous_play(
            account,
            None,
            None,
            Some(start),
            Some(t_23h45m),
            t_24h,
            &cfg,
        );
        assert_eq!(start2, t0);
        let ev = ev_24h.expect("24h continuous play must trigger ContinuousPlayDuration");
        assert_eq!(ev.kind, AntiCheatSignalKind::ContinuousPlayDuration);
        assert!(ev.validate().is_ok());

        // Taking a 45-minute break resets the window cleanly.
        let t_after_break = t_24h + Duration::minutes(45);
        let (reset_start, ev_after_break) = evaluate_continuous_play(
            account,
            None,
            None,
            Some(start),
            Some(t_24h),
            t_after_break,
            &cfg,
        );
        assert_eq!(reset_start, t_after_break);
        assert!(ev_after_break.is_none());
    }

    #[test]
    fn win_and_finish_tracker_flags_impossible_win_rate_or_instant_finishes() {
        let cfg = default_cfg();
        let account = Uuid::new_v4();
        let mut tracker = WinAndFinishTracker::new();

        // 20 matches with 50% win rate and 18 turns -> clean.
        for i in 0..20 {
            let ev = tracker.record_outcome(account, None, None, i % 2 == 0, 18, &cfg, 1_000);
            assert!(ev.is_none(), "normal 50% player must not trigger");
        }

        // Bot winning 19 of 20 matches in 2 turns -> triggers WinRateOrFinishAnomaly.
        let bot = Uuid::new_v4();
        let mut triggered = None;
        for _ in 0..20 {
            if let Some(ev) = tracker.record_outcome(bot, None, None, true, 2, &cfg, 2_000) {
                triggered = Some(ev);
            }
        }
        let ev = triggered.expect("impossible win rate & 2-turn finishes must trigger");
        assert_eq!(ev.kind, AntiCheatSignalKind::WinRateOrFinishAnomaly);
        assert_eq!(ev.severity, AntiCheatSeverity::Critical);
        assert!(ev.validate().is_ok());
    }

    #[test]
    fn rng_health_monitor_passes_uniform_csprng_and_catches_biased_deals() {
        let cfg = default_cfg();
        let mut healthy_monitor = RngHealthMonitor::from_config(&cfg);
        let mut rng = SeededRng::from_u64(0xCAFE_BABE_1234_5678);

        for idx in 0..100 {
            let color = TileColor::ALL[(rng.next_u64() as usize) % 4];
            let num = TileNumber::ALL[(rng.next_u64() as usize) % 13];
            let ind = Indicator::new(Tile::numbered(TileId((idx % 100) as u8), color, num))
                .expect("numbered tile is valid indicator");
            let report = healthy_monitor.record_indicator(ind);
            if idx == 99 {
                assert!(
                    report.healthy,
                    "uniform RNG should remain healthy (color_chi2={}, num_chi2={})",
                    report.color_chi_square, report.number_chi_square
                );
            }
        }

        // Rigged RNG dealing Red-7 every single time must trigger RngHealthAnomaly.
        let mut rigged_monitor = RngHealthMonitor::from_config(&cfg);
        let rigged_ind = Indicator::new(Tile::numbered(
            TileId(1),
            TileColor::Red,
            TileNumber::new(7).unwrap(),
        ))
        .unwrap();
        let mut final_report = rigged_monitor.report();
        for _ in 0..100 {
            final_report = rigged_monitor.record_indicator(rigged_ind);
        }
        assert!(!final_report.healthy, "biased deals must fail RNG health");
        let ev =
            RngHealthMonitor::build_anomaly_event(&final_report, Uuid::new_v4(), None, None, 5_000)
                .expect("unhealthy RNG report must emit RngHealthAnomaly");
        assert_eq!(ev.kind, AntiCheatSignalKind::RngHealthAnomaly);
        assert_eq!(ev.trust_delta, 0.0);
        assert!(ev.validate().is_ok());
    }
}
