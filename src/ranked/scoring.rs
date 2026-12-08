//! Pure game-point extraction and OpenSkill rating updates for completed ranked rounds.
//!
//! Converts authoritative [`CompletedRoundSnapshot`] outcomes from `libreokey-classic` and
//! `libreokey-101` into:
//! - Higher-is-better pure game points (`score_delta`) and `won` flags for every seat
//! - Plackett-Luce OpenSkill team inputs & ranks (4 single-player teams for Solo, 2 two-player
//!   teams `[South, North]` vs `[East, West]` for 2v2 Partnership)
//! - Atomic [`RankedStore::record_match_and_ratings`] persistence

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use libreokey_101::RoundOutcome as Okey101RoundOutcome;
use libreokey_classic::{INDICATOR_DECLARATION_PENALTY, RoundOutcome as ClassicRoundOutcome};
use libreokey_core::{PlayMode, Seat, Team};
use libreokey_protocol::{AccountId, TableId};
use uuid::Uuid;

use crate::achievements::CompletedRoundSnapshot;
use crate::ranked::ladder::RankedLadder;
use crate::ranked::openskill::{SkillRating, ranks_from_scores, rate_teams};
use crate::ranked::store::{
    CompletedRankedMatchRecord, CompletedRankedParticipantRecord, RankedStore, RankedStoreError,
    RatingUpdate,
};

/// Seat ownership metadata extracted from a finished ranked [`crate::match_engine::TableSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedRankedSeat {
    /// Table seat (`South`, `East`, `North`, `West`).
    pub seat: Seat,
    /// Owning human account ID, if any (preserved even if temporarily under AI takeover so players
    /// cannot dodge ranked rating updates by disconnecting).
    pub account_id: Option<AccountId>,
    /// Canonical display username, if human-owned.
    pub username: Option<String>,
    /// `true` strictly for permanent AI bot seats (always `false` for human-owned seats).
    pub is_permanent_ai: bool,
    /// Optional `/24` IPv4 or `/64` IPv6 network CIDR recorded for anti-collusion auditing.
    pub ip_prefix: Option<String>,
    /// Optional hashed device fingerprint recorded for anti-collusion auditing.
    pub device_fingerprint_hash: Option<String>,
}

/// Computed pure game points and win status for a single seat in a completed round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatRoundPerformance {
    /// Table seat.
    pub seat: Seat,
    /// Pure game points delta (higher is strictly better across both Klasik and 101 Okey).
    pub score_delta: i32,
    /// Whether this seat (or its partnership team) won the round.
    pub won: bool,
}

/// Pure domain evaluation of a finished ranked round ready for OpenSkill rating updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedRoundOutcome {
    /// Per-seat pure game points and win flags in `Seat::ALL` order (`[South, East, North, West]`).
    pub seats: [SeatRoundPerformance; 4],
    /// Team ranks passed to [`rate_teams`]:
    /// - Solo: 4 ranks in `Seat::ALL` order `[South, East, North, West]`
    /// - Partnership: 2 ranks `[TeamA (South+North), TeamB (East+West)]`
    pub team_ranks: Vec<usize>,
}

/// Derives pure game points (`score_delta`), `won` flags, and Plackett-Luce OpenSkill team ranks
/// from an authoritative [`CompletedRoundSnapshot`].
///
/// Pure game point conventions (zero chips/betting, strictly higher = better):
/// - **Klasik Okey**:
///   - Round winner (or winning team) earns `+win_penalty` (`+2`, `+4`, or `+8`); opponents lose `-win_penalty`.
///   - Gösterge declarer earns `+1`; opponents lose `-1`.
///   - Stock-exhaustion draw awards `0` win points (preserving any gösterge delta).
/// - **101 Okey**:
///   - Official 101 scoring is lower-is-better (winner `-101`/`-202`/`-404`, losers positive leftover points).
///   - Negating the official delta (`-delta`) yields strictly higher-is-better pure game points
///     (winner `+101`/`+202`/`+404`, unopened loser `-202`, etc.).
///   - In 2v2 Partnership mode, teams are ranked by team net score (`-team_a` vs `-team_b`), breaking
///     exact ties in favor of the winning team if a finish occurred.
pub fn evaluate_ranked_round(
    ladder: RankedLadder,
    round: &CompletedRoundSnapshot,
) -> RankedRoundOutcome {
    match (ladder.play_mode(), round) {
        (PlayMode::Solo, CompletedRoundSnapshot::Classic { summary, .. }) => {
            let mut deltas = [0_i32; 4];
            if let Some(declarer) = summary.indicator_declared_by {
                for seat in Seat::ALL {
                    if seat == declarer {
                        deltas[seat.index()] += INDICATOR_DECLARATION_PENALTY;
                    } else {
                        deltas[seat.index()] -= INDICATOR_DECLARATION_PENALTY;
                    }
                }
            }
            let winner_seat = match &summary.outcome {
                ClassicRoundOutcome::Won {
                    winner,
                    win_penalty,
                    ..
                } => {
                    for seat in Seat::ALL {
                        if seat == *winner {
                            deltas[seat.index()] += *win_penalty;
                        } else {
                            deltas[seat.index()] -= *win_penalty;
                        }
                    }
                    Some(*winner)
                }
                ClassicRoundOutcome::DrawStockExhausted => None,
            };

            let seats = Seat::ALL.map(|seat| SeatRoundPerformance {
                seat,
                score_delta: deltas[seat.index()],
                won: winner_seat == Some(seat),
            });
            let team_ranks = ranks_from_scores(&deltas);
            RankedRoundOutcome { seats, team_ranks }
        }
        (PlayMode::Partnership, CompletedRoundSnapshot::Classic { summary, .. }) => {
            let mut team_a_points = 0_i32;
            let mut team_b_points = 0_i32;

            if let Some(declarer) = summary.indicator_declared_by {
                match declarer.team() {
                    Team::TeamA => {
                        team_a_points += INDICATOR_DECLARATION_PENALTY;
                        team_b_points -= INDICATOR_DECLARATION_PENALTY;
                    }
                    Team::TeamB => {
                        team_b_points += INDICATOR_DECLARATION_PENALTY;
                        team_a_points -= INDICATOR_DECLARATION_PENALTY;
                    }
                }
            }

            let winning_team = match &summary.outcome {
                ClassicRoundOutcome::Won {
                    winning_team,
                    win_penalty,
                    ..
                } => {
                    match winning_team {
                        Team::TeamA => {
                            team_a_points += *win_penalty;
                            team_b_points -= *win_penalty;
                        }
                        Team::TeamB => {
                            team_b_points += *win_penalty;
                            team_a_points -= *win_penalty;
                        }
                    }
                    Some(*winning_team)
                }
                ClassicRoundOutcome::DrawStockExhausted => None,
            };

            let seats = Seat::ALL.map(|seat| {
                let team = seat.team();
                let score_delta = match team {
                    Team::TeamA => team_a_points,
                    Team::TeamB => team_b_points,
                };
                SeatRoundPerformance {
                    seat,
                    score_delta,
                    won: winning_team == Some(team),
                }
            });

            let team_ranks = match winning_team {
                Some(Team::TeamA) => vec![1, 2],
                Some(Team::TeamB) => vec![2, 1],
                None => ranks_from_scores(&[team_a_points, team_b_points]),
            };

            RankedRoundOutcome { seats, team_ranks }
        }
        (PlayMode::Solo, CompletedRoundSnapshot::Okey101 { summary, .. }) => {
            let winner_seat = match &summary.outcome {
                Okey101RoundOutcome::Win { winner, .. } => Some(*winner),
                Okey101RoundOutcome::Draw => None,
            };
            let deltas = Seat::ALL.map(|seat| summary.deltas.for_seat(seat).saturating_neg());
            let seats = Seat::ALL.map(|seat| SeatRoundPerformance {
                seat,
                score_delta: deltas[seat.index()],
                won: winner_seat == Some(seat),
            });
            let team_ranks = ranks_from_scores(&deltas);
            RankedRoundOutcome { seats, team_ranks }
        }
        (PlayMode::Partnership, CompletedRoundSnapshot::Okey101 { summary, .. }) => {
            let team_a_raw = summary.deltas.for_team(Team::TeamA).unwrap_or_else(|| {
                summary.deltas.for_seat(Seat::South) + summary.deltas.for_seat(Seat::North)
            });
            let team_b_raw = summary.deltas.for_team(Team::TeamB).unwrap_or_else(|| {
                summary.deltas.for_seat(Seat::East) + summary.deltas.for_seat(Seat::West)
            });
            let team_a_points = team_a_raw.saturating_neg();
            let team_b_points = team_b_raw.saturating_neg();

            let finished_winning_team = match &summary.outcome {
                Okey101RoundOutcome::Win {
                    winning_team,
                    winner,
                    ..
                } => Some(winning_team.unwrap_or_else(|| winner.team())),
                Okey101RoundOutcome::Draw => None,
            };

            let team_ranks = if team_a_points > team_b_points {
                vec![1, 2]
            } else if team_b_points > team_a_points {
                vec![2, 1]
            } else {
                match finished_winning_team {
                    Some(Team::TeamA) => vec![1, 2],
                    Some(Team::TeamB) => vec![2, 1],
                    None => vec![1, 1],
                }
            };

            let effective_winner = if team_ranks[0] < team_ranks[1] {
                Some(Team::TeamA)
            } else if team_ranks[1] < team_ranks[0] {
                Some(Team::TeamB)
            } else {
                None
            };

            let seats = Seat::ALL.map(|seat| {
                let team = seat.team();
                let score_delta = match team {
                    Team::TeamA => team_a_points,
                    Team::TeamB => team_b_points,
                };
                SeatRoundPerformance {
                    seat,
                    score_delta,
                    won: effective_winner == Some(team),
                }
            });

            RankedRoundOutcome { seats, team_ranks }
        }
    }
}

/// Loads all 4 participants' current OpenSkill ratings for `ladder`, computes Plackett-Luce
/// updates from `round`, and atomically persists both the match record and updated ratings into
/// `store`.
pub async fn record_completed_ranked_round(
    store: &dyn RankedStore,
    ladder: RankedLadder,
    table_id: &TableId,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    round: &CompletedRoundSnapshot,
    seats: &[CompletedRankedSeat],
) -> Result<Vec<RatingUpdate>, RankedStoreError> {
    let evaluation = evaluate_ranked_round(ladder, round);

    let mut seat_map: HashMap<Seat, &CompletedRankedSeat> = HashMap::with_capacity(4);
    for s in seats {
        seat_map.insert(s.seat, s);
    }

    // Load current OpenSkill rating for each seat (defaulting to prior mu=25, sigma=25/3).
    let mut seat_uuids: [Option<Uuid>; 4] = [None; 4];
    let mut current_ratings: [SkillRating; 4] = [SkillRating::default(); 4];
    for seat in Seat::ALL {
        if let Some(info) = seat_map.get(&seat)
            && !info.is_permanent_ai
            && let Some(acc_id) = &info.account_id
            && let Ok(uuid) = Uuid::parse_str(acc_id.as_str())
        {
            seat_uuids[seat.index()] = Some(uuid);
            if let Some(rec) = store.get_rating(uuid, ladder).await? {
                current_ratings[seat.index()] = rec.rating;
            }
        }
    }

    // Compute Plackett-Luce OpenSkill updates.
    let updated_ratings: [SkillRating; 4] = match ladder.play_mode() {
        PlayMode::Solo => {
            let teams = vec![
                vec![current_ratings[Seat::South.index()]],
                vec![current_ratings[Seat::East.index()]],
                vec![current_ratings[Seat::North.index()]],
                vec![current_ratings[Seat::West.index()]],
            ];
            let next = rate_teams(&teams, &evaluation.team_ranks);
            [next[0][0], next[1][0], next[2][0], next[3][0]]
        }
        PlayMode::Partnership => {
            let teams = vec![
                vec![
                    current_ratings[Seat::South.index()],
                    current_ratings[Seat::North.index()],
                ],
                vec![
                    current_ratings[Seat::East.index()],
                    current_ratings[Seat::West.index()],
                ],
            ];
            let next = rate_teams(&teams, &evaluation.team_ranks);
            [
                next[0][0], // South (TeamA 0)
                next[1][0], // East  (TeamB 0)
                next[0][1], // North (TeamA 1)
                next[1][1], // West  (TeamB 1)
            ]
        }
    };

    let mut participants = Vec::with_capacity(4);
    let mut rating_updates = Vec::with_capacity(4);

    for seat in Seat::ALL {
        let idx = seat.index();
        let perf = evaluation.seats[idx];
        let seat_info = seat_map.get(&seat);
        let account_uuid = seat_uuids[idx];

        participants.push(CompletedRankedParticipantRecord {
            seat,
            account_id: account_uuid,
            username: seat_info.and_then(|s| s.username.clone()),
            is_ai: seat_info.is_none_or(|s| s.is_permanent_ai),
            ip_prefix: seat_info.and_then(|s| s.ip_prefix.clone()),
            device_fingerprint_hash: seat_info.and_then(|s| s.device_fingerprint_hash.clone()),
            score_delta: perf.score_delta,
            won: perf.won,
        });

        if let Some(account_id) = account_uuid {
            rating_updates.push(RatingUpdate {
                account_id,
                ladder,
                rating: updated_ratings[idx],
                matches_played_delta: 1,
                updated_at: finished_at,
            });
        }
    }

    let summary_json = serde_json::json!({
        "table_id": table_id.as_str(),
        "ladder": ladder.ladder_key(),
        "team_ranks": evaluation.team_ranks,
        "seats": evaluation.seats.iter().map(|s| serde_json::json!({
            "seat": s.seat,
            "score_delta": s.score_delta,
            "won": s.won,
        })).collect::<Vec<_>>(),
    });

    let record = CompletedRankedMatchRecord {
        match_id: Uuid::new_v4(),
        table_id: Uuid::parse_str(table_id.as_str()).ok(),
        ladder,
        started_at,
        finished_at,
        summary_json: Some(summary_json),
        participants,
    };

    store
        .record_match_and_ratings(record, &rating_updates)
        .await?;

    Ok(rating_updates)
}
