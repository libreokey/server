//! Pure round-to-telemetry extractor feeding [`crate::collusion::CollusionStore`].
//!
//! Converts authoritative [`CompletedRoundData`] into directed [`PairTelemetryEvent`] records
//! capturing:
//! - Repeated co-seating across `PublicCasual` and `Ranked` tables (strictly excluding
//!   `FriendTable` so private `OKY-XXXX` tables among friends never trigger anti-collusion)
//! - Directed discard counts (`seat -> seat.next()`)
//! - `işler taş` playable-tile & non-winning real-Okey feeding (`seat -> seat.next()`)
//! - Discard pickup counts (`from_seat -> seat`)
//! - Opposing one-sided loss outcomes using pure game-point evaluations

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use libreokey_101::{Okey101Event, PenaltyReason};
use libreokey_classic::{ClassicEvent, RoundOutcome as ClassicRoundOutcome};
use libreokey_core::{Indicator, PlayMode, Seat};
use libreokey_protocol::TableKind;
use uuid::Uuid;

use crate::achievements::CompletedRoundSnapshot;
use crate::collusion::PairTelemetryEvent;
use crate::match_engine::CompletedRoundData;
use crate::ranked::{RankedLadder, evaluate_ranked_round};

#[derive(Debug, Default, Clone, Copy)]
struct DirectedInteractionAccumulator {
    discards_to_target: u32,
    isler_tas_fed_to_target: u32,
    discard_pickups_by_target: u32,
}

/// Extracts directed [`PairTelemetryEvent`] records from a completed online round.
///
/// Returns an empty vector when:
/// - `completed.table_kind == TableKind::FriendTable` (friends playing private rooms are never
///   flagged by anti-collusion)
/// - Fewer than 2 distinct human UUID accounts participated in the round
pub fn extract_pair_events(
    completed: &CompletedRoundData,
    match_id: Uuid,
    played_at: DateTime<Utc>,
) -> Vec<PairTelemetryEvent> {
    let table_kind = match completed.table_kind {
        TableKind::FriendTable => return Vec::new(),
        TableKind::PublicCasual => "public_casual",
        TableKind::Ranked => "ranked",
    };

    let mut seat_accounts: [Option<Uuid>; 4] = [None; 4];
    for seat_owner in &completed.ranked_seats {
        if seat_owner.is_permanent_ai {
            continue;
        }
        if let Some(account_id) = &seat_owner.account_id
            && let Ok(uuid) = Uuid::parse_str(account_id.as_str())
        {
            seat_accounts[seat_owner.seat.index()] = Some(uuid);
        }
    }

    let human_seats: Vec<(Seat, Uuid)> = Seat::ALL
        .into_iter()
        .filter_map(|seat| seat_accounts[seat.index()].map(|id| (seat, id)))
        .collect();
    if human_seats.len() < 2 {
        return Vec::new();
    }

    let interactions = collect_directed_interactions(&completed.round);
    let seat_scores = evaluate_seat_scores(completed.play_mode, &completed.round);

    let mut events = Vec::with_capacity(human_seats.len() * (human_seats.len() - 1));
    for &(source_seat, source_id) in &human_seats {
        for &(target_seat, target_id) in &human_seats {
            if source_seat == target_seat || source_id == target_id {
                continue;
            }

            let metrics = interactions
                .get(&(source_seat, target_seat))
                .copied()
                .unwrap_or_default();

            let are_opponents = match completed.play_mode {
                PlayMode::Solo => true,
                PlayMode::Partnership => source_seat.team() != target_seat.team(),
            };

            let (decisive_opposing_match, source_lost_to_target) = if are_opponents {
                let source_perf = seat_scores[source_seat.index()];
                let target_perf = seat_scores[target_seat.index()];
                if source_perf.score_delta != target_perf.score_delta {
                    (true, source_perf.score_delta < target_perf.score_delta)
                } else if source_perf.won != target_perf.won {
                    (true, !source_perf.won && target_perf.won)
                } else {
                    (false, false)
                }
            } else {
                (false, false)
            };

            events.push(PairTelemetryEvent {
                id: Uuid::new_v4(),
                match_id,
                table_kind: table_kind.to_owned(),
                played_at,
                source_account_id: source_id,
                target_account_id: target_id,
                discards_to_target: metrics.discards_to_target,
                isler_tas_fed_to_target: metrics.isler_tas_fed_to_target,
                discard_pickups_by_target: metrics.discard_pickups_by_target,
                source_lost_to_target,
                decisive_opposing_match,
            });
        }
    }

    events
}

fn evaluate_seat_scores(
    play_mode: PlayMode,
    round: &CompletedRoundSnapshot,
) -> [crate::ranked::SeatRoundPerformance; 4] {
    let ladder = match (round, play_mode) {
        (CompletedRoundSnapshot::Classic { .. }, PlayMode::Solo) => RankedLadder::ClassicSolo,
        (CompletedRoundSnapshot::Classic { .. }, PlayMode::Partnership) => {
            RankedLadder::ClassicPartnership
        }
        (CompletedRoundSnapshot::Okey101 { .. }, PlayMode::Solo) => RankedLadder::Okey101Solo,
        (CompletedRoundSnapshot::Okey101 { .. }, PlayMode::Partnership) => {
            RankedLadder::Okey101Partnership
        }
    };
    evaluate_ranked_round(ladder, round).seats
}

fn collect_directed_interactions(
    round: &CompletedRoundSnapshot,
) -> HashMap<(Seat, Seat), DirectedInteractionAccumulator> {
    let mut map: HashMap<(Seat, Seat), DirectedInteractionAccumulator> = HashMap::new();

    match round {
        CompletedRoundSnapshot::Okey101 { events, .. } => {
            for event in events {
                match event {
                    Okey101Event::TileDiscarded { seat, .. } => {
                        let recipient = seat.next();
                        map.entry((*seat, recipient))
                            .or_default()
                            .discards_to_target += 1;
                    }
                    Okey101Event::PenaltyApplied(record) => {
                        if matches!(
                            record.reason,
                            PenaltyReason::DiscardedPlayableTile { .. }
                                | PenaltyReason::DiscardedRealOkey { .. }
                        ) {
                            let recipient = record.seat.next();
                            map.entry((record.seat, recipient))
                                .or_default()
                                .isler_tas_fed_to_target += 1;
                        }
                    }
                    Okey101Event::TileDrawnFromDiscard {
                        seat, from_seat, ..
                    } => {
                        map.entry((*from_seat, *seat))
                            .or_default()
                            .discard_pickups_by_target += 1;
                    }
                    _ => {}
                }
            }
        }
        CompletedRoundSnapshot::Classic { events, summary } => {
            let mut indicator: Option<Indicator> = None;
            let winning_seat = match &summary.outcome {
                ClassicRoundOutcome::Won { winner, .. } => Some(*winner),
                ClassicRoundOutcome::DrawStockExhausted => None,
            };

            let last_discard_idx = events
                .iter()
                .rposition(|ev| matches!(ev, ClassicEvent::TileDiscarded { .. }));

            for (idx, event) in events.iter().enumerate() {
                match event {
                    ClassicEvent::RoundStarted { indicator: ind, .. } => {
                        indicator = Some(*ind);
                    }
                    ClassicEvent::TileDiscarded { seat, tile } => {
                        let recipient = seat.next();
                        let entry = map.entry((*seat, recipient)).or_default();
                        entry.discards_to_target += 1;

                        let is_winning_final_discard =
                            Some(idx) == last_discard_idx && winning_seat == Some(*seat);
                        if !is_winning_final_discard
                            && indicator.is_some_and(|ind| ind.is_real_okey(tile))
                        {
                            entry.isler_tas_fed_to_target += 1;
                        }
                    }
                    ClassicEvent::TileDrawnFromDiscard {
                        seat, from_seat, ..
                    } => {
                        map.entry((*from_seat, *seat))
                            .or_default()
                            .discard_pickups_by_target += 1;
                    }
                    _ => {}
                }
            }
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use libreokey_101::{
        FinishKind, FoldingMode, MeldId, Okey101RoundSummary, PenaltyRecord,
        RoundOutcome as Okey101RoundOutcome, ScoreDeltas as Okey101ScoreDeltas, SeatScoreBreakdown,
    };
    use libreokey_classic::{
        ClassicRoundSummary, FinishKind as ClassicFinishKind, RoundOutcome as ClassicRoundOutcome,
        WinningHand,
    };
    use libreokey_core::{Tile, TileColor, TileId, TileNumber};
    use libreokey_protocol::{AccountId, TableId};

    use super::*;
    use crate::ranked::CompletedRankedSeat;

    fn seat_owners(ids: [Uuid; 4]) -> Vec<CompletedRankedSeat> {
        Seat::ALL
            .into_iter()
            .zip(ids)
            .map(|(seat, id)| CompletedRankedSeat {
                seat,
                account_id: Some(AccountId::new(id.to_string()).unwrap()),
                username: Some(format!("user_{}", seat.index())),
                is_permanent_ai: false,
                ip_prefix: None,
                device_fingerprint_hash: None,
            })
            .collect()
    }

    fn zero_breakdown(seat: Seat, total_delta: i32) -> SeatScoreBreakdown {
        SeatScoreBreakdown {
            seat,
            opened: None,
            remaining_tiles_value: 0,
            leftover_okey_count: 0,
            leftover_okey_penalty: 0,
            hand_multiplier: 1,
            hand_delta: total_delta,
            in_round_penalties: 0,
            total_delta,
        }
    }

    fn sample_101_round(
        table_kind: TableKind,
        play_mode: PlayMode,
        ids: [Uuid; 4],
    ) -> CompletedRoundData {
        let indicator = Indicator::new(Tile::numbered(
            TileId(1),
            TileColor::Red,
            TileNumber::new(5).unwrap(),
        ))
        .unwrap();

        let events = vec![
            Okey101Event::RoundStarted {
                starting_seat: Seat::South,
                indicator,
                folding: FoldingMode::NonFolding,
                play_mode,
            },
            Okey101Event::TileDiscarded {
                seat: Seat::South,
                tile_id: TileId(10),
            },
            Okey101Event::PenaltyApplied(PenaltyRecord {
                seat: Seat::South,
                points: 101,
                reason: PenaltyReason::DiscardedPlayableTile {
                    tile_id: TileId(10),
                    target_meld_id: MeldId(1),
                },
                turn_number: 1,
            }),
            Okey101Event::TileDrawnFromDiscard {
                seat: Seat::East,
                from_seat: Seat::South,
                tile_id: TileId(10),
            },
            Okey101Event::TileDiscarded {
                seat: Seat::South,
                tile_id: TileId(11),
            },
            Okey101Event::PenaltyApplied(PenaltyRecord {
                seat: Seat::South,
                points: 101,
                reason: PenaltyReason::DiscardedRealOkey {
                    tile_id: TileId(11),
                },
                turn_number: 2,
            }),
        ];

        let per_seat = [404, -101, 150, 120];
        let deltas = match play_mode {
            PlayMode::Solo => Okey101ScoreDeltas::Solo { seats: per_seat },
            PlayMode::Partnership => Okey101ScoreDeltas::Partnership {
                team_a: 554,
                team_b: 19,
                seats: per_seat,
            },
        };
        let breakdowns = [
            zero_breakdown(Seat::South, 404),
            zero_breakdown(Seat::East, -101),
            zero_breakdown(Seat::North, 150),
            zero_breakdown(Seat::West, 120),
        ];

        let summary = Okey101RoundSummary {
            outcome: Okey101RoundOutcome::Win {
                winner: Seat::East,
                winning_team: (play_mode == PlayMode::Partnership).then_some(Seat::East.team()),
                finish_kind: FinishKind::Normal,
                winner_opened_with_pairs: false,
                winning_discard: None,
            },
            breakdowns,
            deltas,
        };

        CompletedRoundData {
            table_id: TableId::new(Uuid::new_v4().to_string()).unwrap(),
            table_kind,
            play_mode,
            ranked_ladder: (table_kind == TableKind::Ranked).then_some(
                if play_mode == PlayMode::Solo {
                    RankedLadder::Okey101Solo
                } else {
                    RankedLadder::Okey101Partnership
                },
            ),
            started_at: Utc::now(),
            round: CompletedRoundSnapshot::Okey101 { events, summary },
            human_seats: Vec::new(),
            ranked_seats: seat_owners(ids),
        }
    }

    #[test]
    fn friend_table_rounds_are_excluded_from_collusion_telemetry() {
        let ids = [
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ];
        let data = sample_101_round(TableKind::FriendTable, PlayMode::Solo, ids);
        let events = extract_pair_events(&data, Uuid::new_v4(), Utc::now());
        assert!(events.is_empty());
    }

    #[test]
    fn okey101_solo_extracts_discards_isler_tas_pickups_and_opposing_losses() {
        let ids = [
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ];
        let data = sample_101_round(TableKind::Ranked, PlayMode::Solo, ids);
        let events = extract_pair_events(&data, Uuid::new_v4(), Utc::now());
        // 4 * 3 directed human pairs.
        assert_eq!(events.len(), 12);

        let south_to_east = events
            .iter()
            .find(|e| e.source_account_id == ids[0] && e.target_account_id == ids[1])
            .expect("South -> East pair must exist");
        assert_eq!(south_to_east.table_kind, "ranked");
        assert_eq!(south_to_east.discards_to_target, 2);
        assert_eq!(south_to_east.isler_tas_fed_to_target, 2);
        assert_eq!(south_to_east.discard_pickups_by_target, 1);
        assert!(south_to_east.decisive_opposing_match);
        assert!(south_to_east.source_lost_to_target);

        let east_to_south = events
            .iter()
            .find(|e| e.source_account_id == ids[1] && e.target_account_id == ids[0])
            .expect("East -> South pair must exist");
        assert!(east_to_south.decisive_opposing_match);
        assert!(!east_to_south.source_lost_to_target);
    }

    #[test]
    fn partnership_marks_only_cross_team_pairs_as_opposing() {
        let ids = [
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ];
        let data = sample_101_round(TableKind::PublicCasual, PlayMode::Partnership, ids);
        let events = extract_pair_events(&data, Uuid::new_v4(), Utc::now());

        // South (0) and North (2) are teammates on TeamA -> not opposing.
        let south_to_north = events
            .iter()
            .find(|e| e.source_account_id == ids[0] && e.target_account_id == ids[2])
            .unwrap();
        assert!(!south_to_north.decisive_opposing_match);
        assert!(!south_to_north.source_lost_to_target);

        // South (0, TeamA) vs East (1, TeamB) -> opposing, TeamA lost to TeamB.
        let south_to_east = events
            .iter()
            .find(|e| e.source_account_id == ids[0] && e.target_account_id == ids[1])
            .unwrap();
        assert!(south_to_east.decisive_opposing_match);
        assert!(south_to_east.source_lost_to_target);
    }

    #[test]
    fn classic_tracks_non_winning_real_okey_discard_and_pickups() {
        let ids = [
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ];
        let indicator = Indicator::new(Tile::numbered(
            TileId(1),
            TileColor::Blue,
            TileNumber::new(7).unwrap(),
        ))
        .unwrap();
        let real_okey = Tile::numbered(TileId(2), TileColor::Blue, TileNumber::new(8).unwrap());
        let normal_tile = Tile::numbered(TileId(3), TileColor::Yellow, TileNumber::new(4).unwrap());

        let events = vec![
            ClassicEvent::RoundStarted {
                play_mode: PlayMode::Solo,
                starting_seat: Seat::South,
                indicator,
                stock_remaining: 50,
            },
            ClassicEvent::TileDiscarded {
                seat: Seat::South,
                tile: real_okey,
            },
            ClassicEvent::TileDrawnFromDiscard {
                seat: Seat::East,
                from_seat: Seat::South,
                tile: real_okey,
            },
            ClassicEvent::TileDiscarded {
                seat: Seat::East,
                tile: normal_tile,
            },
        ];

        let summary = ClassicRoundSummary::new(
            PlayMode::Solo,
            ClassicRoundOutcome::Won {
                winner: Seat::East,
                winning_team: Seat::East.team(),
                finish_kind: ClassicFinishKind::Standard,
                discarded_okey: false,
                discarded_tile: normal_tile,
                winning_hand: WinningHand::Standard(Vec::new()),
                win_penalty: 2,
            },
            None,
        );

        let data = CompletedRoundData {
            table_id: TableId::new(Uuid::new_v4().to_string()).unwrap(),
            table_kind: TableKind::Ranked,
            play_mode: PlayMode::Solo,
            ranked_ladder: Some(RankedLadder::ClassicSolo),
            started_at: Utc::now(),
            round: CompletedRoundSnapshot::Classic { events, summary },
            human_seats: Vec::new(),
            ranked_seats: seat_owners(ids),
        };

        let pair_events = extract_pair_events(&data, Uuid::new_v4(), Utc::now());
        let south_to_east = pair_events
            .iter()
            .find(|e| e.source_account_id == ids[0] && e.target_account_id == ids[1])
            .unwrap();
        assert_eq!(south_to_east.discards_to_target, 1);
        assert_eq!(south_to_east.isler_tas_fed_to_target, 1);
        assert_eq!(south_to_east.discard_pickups_by_target, 1);
        assert!(south_to_east.source_lost_to_target);
    }
}
