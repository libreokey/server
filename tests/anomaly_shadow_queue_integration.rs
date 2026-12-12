//! End-to-end integration tests for `libreokey/server#8`:
//! - Authenticated `POST /api/v1/telemetry/match` ingestion (neutral `202 Accepted`, zero leakage)
//! - Bot/anomaly detection (move timing variance, desktop mouse linearity, mobile touch entropy,
//!   24h continuous play, win-rate/finish anomalies, server CSPRNG chi-square health, collusion flag)
//! - Silent Shadow Queue matchmaking isolation (shadow accounts only match with shadow accounts)
//! - Silent 7/30/365 leaderboard exclusion while shadow-queued
//! - Automatic self-healing trust recovery after sustained clean online matches

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{Duration, Utc};
use libreokey_classic::{ClassicEvent, ClassicRoundSummary, FinishKind, RoundOutcome, WinningHand};
use libreokey_core::{Indicator, PlayMode, Seat, Tile, TileColor, TileId, TileNumber};
use libreokey_protocol::{AccountId, RegisterAccount, TableId, TableKind};
use libreokey_server::achievements::CompletedRoundSnapshot;
use libreokey_server::anti_cheat::TelemetryIngestResponse;
use libreokey_server::app::{AppState, build_router};
use libreokey_server::collusion::{PairTelemetryEvent, run_collusion_analysis_with_shadow_queue};
use libreokey_server::config::ServerConfig;
use libreokey_server::match_engine::{CompletedRoundData, CompletedRoundParticipant};
use libreokey_server::ranked::{
    CompletedRankedMatchRecord, CompletedRankedParticipantRecord, CompletedRankedSeat,
    LeaderboardResponse, QueueJoinRequest, QueueStateResponse, RankedLadder, RatingUpdate,
    SkillRating,
};
use libreokey_telemetry::{
    AntiCheatSignalKind, ClientInputSummary, DesktopPointerSummary, MobileTouchSummary,
    MoveTimingSummary, OnlineMatchTelemetryBatch, QueuePool, TELEMETRY_SCHEMA_VERSION,
};
use tower::ServiceExt;
use uuid::Uuid;

fn test_config(recovery_clean_matches: u32) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::default();
    cfg.auth.pow_difficulty = 0;
    cfg.auth.register_rate_limit_per_hour = 1_000;
    cfg.matchmaking.training_matches_required = 0;
    cfg.matchmaking.enforce_same_network_ranked_block = false;
    cfg.anti_cheat.shadow_queue_enabled = true;
    cfg.anti_cheat.trust_recovery_clean_matches = recovery_clean_matches;
    cfg.anti_cheat.anomaly.clean_match_trust_gain = 0.15;
    Arc::new(cfg)
}

async fn register_player(state: &AppState, username: &str, ip_last: u8) -> (Uuid, String) {
    let reg = state
        .auth()
        .register_account(
            RegisterAccount {
                username: username.to_owned(),
                password: "StrongPassword!123".to_owned(),
                pow_nonce: 0,
                device_fingerprint: format!("device-{username}-{ip_last}"),
            },
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, ip_last)),
        )
        .await
        .expect("registration should succeed");
    let account_uuid =
        Uuid::parse_str(reg.account_id.as_str()).expect("account_id should be a valid UUID");
    (account_uuid, reg.session_token.as_str().to_owned())
}

fn robotic_desktop_batch(table_id: &str) -> OnlineMatchTelemetryBatch {
    OnlineMatchTelemetryBatch {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        table_id: TableId::new(table_id).unwrap(),
        match_id: format!("match-{table_id}"),
        seat: Seat::South,
        window_start_turn: 1,
        window_end_turn: 16,
        timing: MoveTimingSummary {
            sample_count: 16,
            min_ms: 140,
            max_ms: 148,
            mean_ms: 144.0,
            stddev_ms: 2.2,
            p50_ms: 144,
            p95_ms: 147,
            sub_threshold_fast_moves: 16,
        },
        input: ClientInputSummary::Desktop(DesktopPointerSummary {
            stroke_count: 12,
            mean_straightness_ratio: 0.999,
            mean_curvature_entropy: 0.0,
            mean_velocity_cv: 0.01,
            zero_jitter_stroke_ratio: 1.0,
        }),
    }
}

fn autoclicker_mobile_batch(table_id: &str) -> OnlineMatchTelemetryBatch {
    OnlineMatchTelemetryBatch {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        table_id: TableId::new(table_id).unwrap(),
        match_id: format!("match-{table_id}"),
        seat: Seat::East,
        window_start_turn: 1,
        window_end_turn: 16,
        timing: MoveTimingSummary {
            sample_count: 16,
            min_ms: 180,
            max_ms: 190,
            mean_ms: 185.0,
            stddev_ms: 2.5,
            p50_ms: 185,
            p95_ms: 189,
            sub_threshold_fast_moves: 16,
        },
        input: ClientInputSummary::Mobile(MobileTouchSummary {
            tap_count: 16,
            spatial_entropy_bits: 0.0,
            inter_tap_interval_mean_ms: 500.0,
            inter_tap_interval_stddev_ms: 1.2,
            inter_tap_entropy_bits: 0.0,
            contact_duration_mean_ms: 22.0,
            contact_duration_stddev_ms: 0.0,
            exact_repeat_coord_ratio: 1.0,
        }),
    }
}

fn clean_round_for(account_id: Uuid, now: chrono::DateTime<Utc>) -> CompletedRoundData {
    let ind = Indicator::new(Tile::numbered(
        TileId(1),
        TileColor::Yellow,
        TileNumber::new(4).unwrap(),
    ))
    .unwrap();
    let discard = Tile::numbered(TileId(2), TileColor::Red, TileNumber::new(8).unwrap());
    let mut events = vec![ClassicEvent::RoundStarted {
        play_mode: PlayMode::Solo,
        starting_seat: Seat::South,
        indicator: ind,
        stock_remaining: 48,
    }];
    for i in 0..16 {
        events.push(ClassicEvent::TileDiscarded {
            seat: Seat::ALL[i % 4],
            tile: discard,
        });
    }
    let summary = ClassicRoundSummary::new(
        PlayMode::Solo,
        RoundOutcome::Won {
            winner: Seat::East,
            winning_team: Seat::East.team(),
            finish_kind: FinishKind::Standard,
            discarded_okey: false,
            discarded_tile: discard,
            winning_hand: WinningHand::Standard(Vec::new()),
            win_penalty: 2,
        },
        None,
    );

    CompletedRoundData {
        table_id: TableId::new(Uuid::new_v4().to_string()).unwrap(),
        table_kind: TableKind::PublicCasual,
        play_mode: PlayMode::Solo,
        ranked_ladder: None,
        started_at: now - Duration::minutes(4),
        round: CompletedRoundSnapshot::Classic { events, summary },
        human_seats: vec![CompletedRoundParticipant {
            seat: Seat::South,
            account_id: AccountId::new(account_id.to_string()).unwrap(),
            sender: None,
        }],
        ranked_seats: vec![CompletedRankedSeat {
            seat: Seat::South,
            account_id: Some(AccountId::new(account_id.to_string()).unwrap()),
            username: Some("RecoveringPlayer".to_owned()),
            is_permanent_ai: false,
            ip_prefix: None,
            device_fingerprint_hash: None,
        }],
    }
}

async fn post_telemetry(
    app: &axum::Router,
    token: Option<&str>,
    body: String,
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/api/v1/telemetry/match")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn get_leaderboard(app: &axum::Router, window: &str) -> LeaderboardResponse {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/ranked/leaderboards/classic_solo/{window}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn join_ranked_queue(app: &axum::Router, token: &str) -> QueueStateResponse {
    let payload = serde_json::to_string(&QueueJoinRequest {
        ladder: RankedLadder::ClassicSolo,
        partner_account_id: None,
    })
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/ranked/queue/join")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn telemetry_api_validates_auth_and_schema_and_never_leaks_shadow_queue_status() {
    let state = AppState::without_database(test_config(5));
    let app = build_router(state.clone());

    let (bot_id, bot_token) = register_player(&state, "DesktopBot", 10).await;
    let (mobile_id, mobile_token) = register_player(&state, "MobileClicker", 11).await;

    // 1. Missing bearer token -> 401 Unauthorized
    let valid_json = robotic_desktop_batch("tbl-unauth").to_json().unwrap();
    let (status, _) = post_telemetry(&app, None, valid_json.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Unsupported schema version -> 400 Bad Request
    let bad_schema = valid_json.replace("\"schema_version\":1", "\"schema_version\":99");
    let (status, _) = post_telemetry(&app, Some(&bot_token), bad_schema).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. Valid robotic desktop telemetry -> neutral 202 Accepted without any status leak
    let (status, body) = post_telemetry(&app, Some(&bot_token), valid_json).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let parsed: TelemetryIngestResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed, TelemetryIngestResponse { accepted: true });
    assert!(!body.contains("shadow"));
    assert!(!body.contains("trust"));

    // Internally, DesktopBot is silently placed in ShadowQueue with recorded anomaly events.
    let bot_snap = state
        .shadow_queue()
        .trust_state_snapshot(bot_id, Utc::now())
        .await
        .unwrap();
    assert_eq!(bot_snap.pool, QueuePool::ShadowQueue);
    assert!(!bot_snap.leaderboard_visible);
    let bot_events = state
        .shadow_queue()
        .recent_events(bot_id, 10)
        .await
        .unwrap();
    assert!(
        bot_events
            .iter()
            .any(|e| e.kind == AntiCheatSignalKind::LowTimingVariance)
    );
    assert!(
        bot_events
            .iter()
            .any(|e| e.kind == AntiCheatSignalKind::DesktopLinearityAnomaly)
    );

    // 4. Valid autoclicker mobile telemetry -> neutral 202 Accepted & silent ShadowQueue
    let mobile_json = autoclicker_mobile_batch("tbl-mob-1").to_json().unwrap();
    let (status, _) = post_telemetry(&app, Some(&mobile_token), mobile_json).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let mob_snap = state
        .shadow_queue()
        .trust_state_snapshot(mobile_id, Utc::now())
        .await
        .unwrap();
    assert_eq!(mob_snap.pool, QueuePool::ShadowQueue);
    let mob_events = state
        .shadow_queue()
        .recent_events(mobile_id, 10)
        .await
        .unwrap();
    assert!(
        mob_events
            .iter()
            .any(|e| e.kind == AntiCheatSignalKind::MobileTouchEntropyAnomaly)
    );
}

#[tokio::test]
async fn shadow_queue_isolates_matchmaking_hides_leaderboards_and_self_heals_after_clean_play() {
    let state = AppState::without_database(test_config(5));
    let app = build_router(state.clone());
    let now = Utc::now();

    // Register 4 normal players and 4 bot players.
    let mut normals = Vec::new();
    let mut bots = Vec::new();
    for i in 0..4_u8 {
        normals.push(register_player(&state, &format!("NormalPlayer{i}"), 20 + i).await);
        bots.push(register_player(&state, &format!("BotPlayer{i}"), 40 + i).await);
    }

    // Seed 30 ranked matches over the past 6 days so bot0 & normal0 qualify for 7d/30d/365d leaderboards.
    let bot0_id = bots[0].0;
    let normal0_id = normals[0].0;
    for idx in 0..30_i64 {
        let finished_at = now - Duration::hours(idx * 4 + 1);
        let record = CompletedRankedMatchRecord {
            match_id: Uuid::new_v4(),
            table_id: None,
            ladder: RankedLadder::ClassicSolo,
            started_at: finished_at - Duration::minutes(10),
            finished_at,
            summary_json: None,
            participants: vec![
                CompletedRankedParticipantRecord {
                    seat: Seat::South,
                    account_id: Some(bot0_id),
                    username: Some("BotPlayer0".to_owned()),
                    is_ai: false,
                    ip_prefix: None,
                    device_fingerprint_hash: None,
                    score_delta: 6,
                    won: true,
                },
                CompletedRankedParticipantRecord {
                    seat: Seat::East,
                    account_id: Some(normal0_id),
                    username: Some("NormalPlayer0".to_owned()),
                    is_ai: false,
                    ip_prefix: None,
                    device_fingerprint_hash: None,
                    score_delta: 2,
                    won: false,
                },
                CompletedRankedParticipantRecord {
                    seat: Seat::North,
                    account_id: Some(normals[1].0),
                    username: Some("NormalPlayer1".to_owned()),
                    is_ai: false,
                    ip_prefix: None,
                    device_fingerprint_hash: None,
                    score_delta: -4,
                    won: false,
                },
                CompletedRankedParticipantRecord {
                    seat: Seat::West,
                    account_id: Some(normals[2].0),
                    username: Some("NormalPlayer2".to_owned()),
                    is_ai: false,
                    ip_prefix: None,
                    device_fingerprint_hash: None,
                    score_delta: -4,
                    won: false,
                },
            ],
        };
        let updates = vec![
            RatingUpdate {
                account_id: bot0_id,
                ladder: RankedLadder::ClassicSolo,
                rating: SkillRating::new(28.0, 3.0),
                matches_played_delta: 1,
                updated_at: finished_at,
            },
            RatingUpdate {
                account_id: normal0_id,
                ladder: RankedLadder::ClassicSolo,
                rating: SkillRating::new(28.0, 4.0),
                matches_played_delta: 1,
                updated_at: finished_at,
            },
        ];
        state
            .ranked()
            .store()
            .record_match_and_ratings(record, &updates)
            .await
            .unwrap();
    }

    // Before flagging: BotPlayer0 appears on 7d, 30d, and 365d leaderboards.
    for window in ["7d", "30d", "365d"] {
        let lb = get_leaderboard(&app, window).await;
        assert!(
            lb.entries.iter().any(|e| e.account_id == bot0_id),
            "BotPlayer0 should initially appear on {window} leaderboard"
        );
    }

    // Send robotic telemetry for all 4 bots -> all 4 silently enter ShadowQueue.
    for (idx, (_, token)) in bots.iter().enumerate() {
        let json = robotic_desktop_batch(&format!("tbl-bot-{idx}"))
            .to_json()
            .unwrap();
        let (status, _) = post_telemetry(&app, Some(token), json).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    // After flagging: BotPlayer0 is SILENTLY excluded from 7d, 30d, and 365d leaderboards!
    for window in ["7d", "30d", "365d"] {
        let lb = get_leaderboard(&app, window).await;
        assert!(
            lb.entries.iter().all(|e| e.account_id != bot0_id),
            "shadow-queued BotPlayer0 must be silently excluded from {window} leaderboard"
        );
        assert!(
            lb.entries.iter().any(|e| e.account_id == normal0_id),
            "normal player must remain visible on {window} leaderboard"
        );
    }

    // Matchmaking isolation: 3 normal players + 1 shadow bot MUST NOT match together!
    for normal in &normals[0..3] {
        let resp = join_ranked_queue(&app, &normal.1).await;
        assert!(matches!(resp, QueueStateResponse::Queued { .. }));
    }
    let bot0_join = join_ranked_queue(&app, &bots[0].1).await;
    assert!(
        matches!(bot0_join, QueueStateResponse::Queued { .. }),
        "shadow-queued player must never match with 3 normal players"
    );

    // 4th normal player completes the normal table immediately.
    let normal_table = match join_ranked_queue(&app, &normals[3].1).await {
        QueueStateResponse::Matched { table_id, .. } => table_id,
        other => panic!("expected 4 normal players to match, got {other:?}"),
    };

    // 3 more shadow bots complete the isolated Shadow Queue table exclusively with each other.
    for bot in &bots[1..3] {
        let resp = join_ranked_queue(&app, &bot.1).await;
        assert!(matches!(resp, QueueStateResponse::Queued { .. }));
    }
    let shadow_table = match join_ranked_queue(&app, &bots[3].1).await {
        QueueStateResponse::Matched { table_id, .. } => table_id,
        other => panic!("expected 4 shadow players to match together, got {other:?}"),
    };
    assert_ne!(normal_table, shadow_table);

    // Self-healing trust recovery: BotPlayer0 plays 5 consecutive clean online matches.
    for step in 1..=5_i64 {
        let ts = now + Duration::hours(step);
        let round = clean_round_for(bot0_id, ts);
        state
            .shadow_queue()
            .record_completed_round(&round, ts)
            .await
            .unwrap();
    }

    let healed = state
        .shadow_queue()
        .trust_state_snapshot(bot0_id, now + Duration::hours(6))
        .await
        .unwrap();
    assert_eq!(healed.pool, QueuePool::Normal);
    assert!(healed.leaderboard_visible);
    assert!(healed.trust_score >= 75.0);

    // BotPlayer0 automatically reappears on 7d, 30d, and 365d leaderboards!
    for window in ["7d", "30d", "365d"] {
        let lb = get_leaderboard(&app, window).await;
        assert!(
            lb.entries.iter().any(|e| e.account_id == bot0_id),
            "self-healed BotPlayer0 must reappear on {window} leaderboard"
        );
    }
}

#[tokio::test]
async fn collusion_bridge_and_rng_health_monitoring_work_end_to_end() {
    let state = AppState::without_database(test_config(5));
    let (acc_a, _) = register_player(&state, "ColluderA", 70).await;
    let (acc_b, _) = register_player(&state, "ColluderB", 71).await;
    let now = Utc::now();

    // Seed severe pair collusion telemetry and run the graph sweep with ShadowQueueService attached.
    let mut pair_events = Vec::new();
    for _ in 0..6 {
        let match_id = Uuid::new_v4();
        pair_events.push(PairTelemetryEvent {
            id: Uuid::new_v4(),
            match_id,
            table_kind: "ranked".to_owned(),
            played_at: now,
            source_account_id: acc_a,
            target_account_id: acc_b,
            discards_to_target: 6,
            isler_tas_fed_to_target: 3,
            discard_pickups_by_target: 3,
            source_lost_to_target: true,
            decisive_opposing_match: true,
        });
        pair_events.push(PairTelemetryEvent {
            id: Uuid::new_v4(),
            match_id,
            table_kind: "ranked".to_owned(),
            played_at: now,
            source_account_id: acc_b,
            target_account_id: acc_a,
            discards_to_target: 0,
            isler_tas_fed_to_target: 0,
            discard_pickups_by_target: 0,
            source_lost_to_target: false,
            decisive_opposing_match: true,
        });
    }
    state
        .collusion_store()
        .record_pair_events(&pair_events)
        .await
        .unwrap();

    let report = run_collusion_analysis_with_shadow_queue(
        state.collusion_store().as_ref(),
        state.collusion_guard().as_ref(),
        Some(state.shadow_queue().as_ref()),
        &state.config().anti_cheat,
        now,
    )
    .await
    .unwrap();
    assert_eq!(report.flagged_pairs.len(), 1);

    // Both colluders should have CollusionGraphEdge events and silently enter ShadowQueue.
    for acc in [acc_a, acc_b] {
        let snap = state
            .shadow_queue()
            .trust_state_snapshot(acc, now)
            .await
            .unwrap();
        assert_eq!(snap.pool, QueuePool::ShadowQueue);
        let events = state.shadow_queue().recent_events(acc, 5).await.unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.kind == AntiCheatSignalKind::CollusionGraphEdge)
        );
    }

    // Server RNG health monitor catches rigged uniform-breaking deals without harming healthy accounts.
    let rigged_ind = Indicator::new(Tile::numbered(
        TileId(1),
        TileColor::Red,
        TileNumber::new(1).unwrap(),
    ))
    .unwrap();
    for _ in 0..100 {
        state.shadow_queue().record_rng_deal(rigged_ind);
    }
    let rng_report = state.shadow_queue().rng_health_report();
    assert!(!rng_report.healthy);
    assert!(
        rng_report.color_chi_square
            > state
                .config()
                .anti_cheat
                .anomaly
                .rng_color_chi_square_critical
    );
}
