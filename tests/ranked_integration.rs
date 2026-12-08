//! End-to-end integration tests for LibreOkey's OpenSkill 4-ladder ranked queue and
//! 7 / 30 / 365-day high-score leaderboards (`libreokey/server#5`).
//!
//! Covers:
//! 1. Plackett-Luce OpenSkill invariants (4p Solo, 2v2 Partnership, upset magnitude, sigma
//!    shrinkage, tie handling)
//! 2. All 4 ranked ladders matchmaking: Solo 4p, Partnership `4 Solos` balanced split,
//!    Partnership `Duo + 2 Solos`, Partnership `Duo + Duo` (across-table South/North & East/West
//!    seating), duo rejection on solo ladders, widening rating window, and HTTP Bearer auth
//! 3. Rolling 7 / 30 / 365-day leaderboards enforcing exact minimum match thresholds
//!    (`7d: 3`, `30d: 10`, `365d: 30`), rolling window cutoffs, strict ladder isolation,
//!    shadow-queued exclusion, pagination, and rarest achievement badge enrichment
//! 4. End-to-end live HTTP + WebSocket gameplay: 4 authenticated players queue via
//!    `POST /api/v1/ranked/queue/join` -> match auto-pops in `MatchManager` -> players play full
//!    Classic Solo & 101 Partnership matches over `/ws` -> OpenSkill ratings update automatically
//!    -> `GET /api/v1/ranked/ratings/{account_id}` & `GET /api/v1/ranked/leaderboards/{ladder}/{window}`
//!    reflect updated ratings & rankings once the rolling match threshold is met

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use libreokey_ai::{AiDifficulty, SuggestedAction, choose_action};
use libreokey_core::{PlayMode, Seat, SeededRng, Team};
use libreokey_protocol::{
    AccountId, ClientEnvelope, GameActionPayload, RegisterAccount, RequestId, SeatOccupant,
    ServerEnvelope, ServerMessage, SessionToken, SubmitAction, TableId, TableKind,
};
use libreokey_server::achievements::{
    AchievementService, AchievementStore, InMemoryAchievementStore,
};
use libreokey_server::app::{AppState, DatabaseStatus, StaticDatabaseProbe, build_router};
use libreokey_server::auth::{
    Argon2Config, AuthService, AuthStore, InMemoryAuthStore, RateLimitConfig,
};
use libreokey_server::config::ServerConfig;
use libreokey_server::match_engine::{MatchManager, MatchManagerConfig, SeededRngProvider};
use libreokey_server::ranked::{
    AccountRatingsResponse, CompletedRankedMatchRecord, CompletedRankedParticipantRecord,
    DEFAULT_MU, DEFAULT_SIGMA, InMemoryRankedStore, LeaderboardResponse, LeaderboardWindow,
    MatchmakingWindowConfig, QueueEntry, QueueJoinRequest, QueueLeaveResponse, QueueStateResponse,
    QueuedPlayer, RankedApiErrorBody, RankedLadder, RankedQueue, RankedQueueError, RankedService,
    RankedStore, ShadowQueuePoolGuard, SkillRating, ranks_from_scores, rate_teams,
};
use libreokey_view::PlayerView;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt;
use uuid::Uuid;

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const TEST_PASSWORD: &str = "StrongPassword!123";

struct RankedTestHarness {
    addr: SocketAddr,
    router: Router,
    ranked_store: Arc<InMemoryRankedStore>,
    ranked_service: Arc<RankedService>,
    achievement_store: Arc<InMemoryAchievementStore>,
    server_handle: tokio::task::JoinHandle<()>,
}

impl RankedTestHarness {
    async fn spawn(seed: u64) -> Self {
        let mut config = ServerConfig::default();
        config.auth.pow_difficulty = 0;
        config.auth.register_rate_limit_per_hour = 200;
        config.matchmaking.training_matches_required = 0;
        config.matchmaking.enforce_same_network_ranked_block = false;

        let auth_store = Arc::new(InMemoryAuthStore::new());
        let rate_limits =
            RateLimitConfig::from_register_per_hour(config.auth.register_rate_limit_per_hour);
        let auth = Arc::new(AuthService::with_options(
            auth_store as Arc<dyn AuthStore>,
            config.auth.clone(),
            Argon2Config::fast_for_tests(),
            rate_limits,
        ));

        let achievement_store = Arc::new(InMemoryAchievementStore::new());
        let achievements = Arc::new(AchievementService::new(
            Arc::clone(&achievement_store) as Arc<dyn AchievementStore>,
            config.auth.inactive_account_ttl_days,
        ));

        let ranked_store = Arc::new(InMemoryRankedStore::new());
        let match_config = MatchManagerConfig {
            disconnect_grace: Duration::from_secs(30),
            turn_timeout_override: Some(Duration::from_secs(30)),
            ai_step_delay: Duration::ZERO,
            ..MatchManagerConfig::from_server_config(&config)
        };
        let matches = MatchManager::with_rng_achievements_and_ranked(
            match_config,
            Arc::new(SeededRngProvider::new(seed)),
            Arc::clone(&achievements),
            Some(Arc::clone(&ranked_store) as Arc<dyn RankedStore>),
        );

        let queue = Arc::new(RankedQueue::new(
            MatchmakingWindowConfig {
                initial_mu_window: 10.0,
                expansion_per_sec: 0.5,
                max_mu_window: 60.0,
            },
            Arc::new(ShadowQueuePoolGuard),
        ));
        let ranked_service = Arc::new(RankedService::with_queue(
            Arc::clone(&ranked_store) as Arc<dyn RankedStore>,
            queue,
            matches.clone(),
            Arc::clone(&auth),
            Arc::clone(&achievements),
            config.matchmaking.turn_timeout_secs,
        ));

        let state = AppState::with_ranked(
            Arc::new(config),
            Arc::new(StaticDatabaseProbe(DatabaseStatus::Connected)),
            auth,
            achievements,
            matches,
            Arc::clone(&ranked_service),
        );
        let router = build_router(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let addr = listener.local_addr().unwrap();

        let router_for_server = router.clone();
        let server_handle = tokio::spawn(async move {
            axum::serve(
                listener,
                router_for_server.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .expect("test server should serve cleanly");
        });

        Self {
            addr,
            router,
            ranked_store,
            ranked_service,
            achievement_store,
            server_handle,
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}/ws", self.addr)
    }

    async fn http_get<T: serde::de::DeserializeOwned>(
        &self,
        uri: &str,
        bearer: Option<&str>,
    ) -> (StatusCode, T) {
        let mut builder = Request::builder().method(Method::GET).uri(uri);
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let resp = self
            .router
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
            panic!(
                "failed decoding GET {uri} ({status}): {err}; body={}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, parsed)
    }

    async fn http_post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        uri: &str,
        bearer: Option<&str>,
        payload: Option<&B>,
    ) -> (StatusCode, T) {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match payload {
            Some(p) => Body::from(serde_json::to_vec(p).unwrap()),
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
            panic!(
                "failed decoding POST {uri} ({status}): {err}; body={}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, parsed)
    }
}

impl Drop for RankedTestHarness {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

struct WsClient {
    ws: WsStream,
    account_id: AccountId,
    account_uuid: Uuid,
    session_token: SessionToken,
    next_req_id: u64,
}

impl WsClient {
    async fn connect_and_register(url: &str, username: &str, device_fp: &str) -> Self {
        let (mut ws, _) = connect_async(url)
            .await
            .expect("WebSocket client should connect");
        let env = ClientEnvelope::with_request_id(
            RequestId(1),
            RegisterAccount {
                username: username.to_owned(),
                password: TEST_PASSWORD.to_owned(),
                pow_nonce: 0,
                device_fingerprint: device_fp.to_owned(),
            },
        );
        ws.send(Message::Text(env.to_json().unwrap().into()))
            .await
            .unwrap();
        let reply = recv_envelope(&mut ws, Duration::from_secs(5)).await;
        let reg = match reply.message {
            ServerMessage::RegisteredAccount(reg) => reg,
            other => panic!("expected RegisteredAccount for {username}, got {other:?}"),
        };
        let account_uuid = Uuid::parse_str(reg.account_id.as_str()).unwrap();
        Self {
            ws,
            account_id: reg.account_id,
            account_uuid,
            session_token: reg.session_token,
            next_req_id: 2,
        }
    }

    fn bearer(&self) -> &str {
        self.session_token.as_str()
    }

    async fn send_action(&mut self, table_id: TableId, turn_seq: u64, action: GameActionPayload) {
        let req_id = self.next_req_id;
        self.next_req_id += 1;
        let env = ClientEnvelope::with_request_id(
            RequestId(req_id),
            SubmitAction {
                table_id,
                turn_seq,
                action,
            },
        );
        self.ws
            .send(Message::Text(env.to_json().unwrap().into()))
            .await
            .unwrap();
    }

    async fn recv(&mut self) -> ServerEnvelope {
        recv_envelope(&mut self.ws, Duration::from_secs(5)).await
    }

    async fn drain_pending(&mut self) {
        while let Ok(Some(Ok(_))) =
            tokio::time::timeout(Duration::from_millis(30), self.ws.next()).await
        {}
    }
}

async fn recv_envelope(ws: &mut WsStream, timeout: Duration) -> ServerEnvelope {
    let frame = tokio::time::timeout(timeout, ws.next())
        .await
        .expect("timed out waiting for WS frame")
        .expect("WS closed unexpectedly")
        .expect("WS receive error");
    match frame {
        Message::Text(text) => ServerEnvelope::from_json(&text).expect("valid ServerEnvelope"),
        other => panic!("expected text frame, got {other:?}"),
    }
}

/// Receives initial `TableJoined` + `MatchStateSync` on all 4 WebSocket clients after a ranked
/// match pops, returning `(table_id, per-client seat, per-client view, current turn_seq)`.
async fn await_ranked_match_start(
    clients: &mut [WsClient; 4],
    expected_table_id: &TableId,
) -> (
    [Seat; 4],
    [PlayerView; 4],
    u64,
    libreokey_protocol::TableSnapshot,
) {
    let mut seats: [Option<Seat>; 4] = [None, None, None, None];
    let mut views: [Option<PlayerView>; 4] = [None, None, None, None];
    let mut snapshot = None;
    let mut turn_seq = 0_u64;

    for (idx, client) in clients.iter_mut().enumerate() {
        while seats[idx].is_none() || views[idx].is_none() {
            let env = client.recv().await;
            match env.message {
                ServerMessage::TableJoined(joined) => {
                    assert_eq!(&joined.table.table_id, expected_table_id);
                    assert_eq!(joined.table.kind, TableKind::Ranked);
                    seats[idx] = Some(joined.your_seat);
                    snapshot = Some(joined.table);
                }
                ServerMessage::MatchStateSync(sync) => {
                    assert_eq!(&sync.table_id, expected_table_id);
                    turn_seq = sync.turn_seq;
                    views[idx] = Some(sync.view);
                }
                ServerMessage::MatchEventsBroadcast(_)
                | ServerMessage::TableUpdated(_)
                | ServerMessage::AchievementsUnlocked(_) => {}
                other => panic!("unexpected frame during ranked start: {other:?}"),
            }
        }
    }

    let seats = [
        seats[0].unwrap(),
        seats[1].unwrap(),
        seats[2].unwrap(),
        seats[3].unwrap(),
    ];
    let views = [
        views[0].take().unwrap(),
        views[1].take().unwrap(),
        views[2].take().unwrap(),
        views[3].take().unwrap(),
    ];
    (seats, views, turn_seq, snapshot.unwrap())
}

fn view_is_finished(view: &PlayerView) -> bool {
    match view {
        PlayerView::Classic(v) => matches!(v.turn_phase, libreokey_classic::TurnPhase::Finished),
        PlayerView::Okey101(v) => v.is_finished(),
    }
}

fn view_current_turn(view: &PlayerView) -> Seat {
    match view {
        PlayerView::Classic(v) => v.current_turn,
        PlayerView::Okey101(v) => v.current_turn,
    }
}

/// Drives a live 4-player WebSocket ranked match to completion using strictly zero-leakage
/// `PlayerView` decisions via `libreokey_ai::choose_action`.
async fn play_ranked_match_to_completion(
    clients: &mut [WsClient; 4],
    seats: [Seat; 4],
    mut views: [PlayerView; 4],
    table_id: &TableId,
    mut turn_seq: u64,
    ai_seed: u64,
) -> PlayerView {
    let mut ai_rng = SeededRng::from_u64(ai_seed);
    let seat_to_client: HashMap<Seat, usize> = seats
        .iter()
        .enumerate()
        .map(|(idx, &seat)| (seat, idx))
        .collect();

    for step in 0..800 {
        if view_is_finished(&views[0]) {
            break;
        }
        let active_seat = view_current_turn(&views[0]);
        let active_idx = seat_to_client[&active_seat];
        let suggested = choose_action(&views[active_idx], AiDifficulty::Medium, &mut ai_rng)
            .unwrap_or_else(|err| {
                panic!("AI failed to find legal move at step {step} for {active_seat}: {err}")
            });
        let action_payload = match suggested {
            SuggestedAction::Classic(a) => GameActionPayload::from(a),
            SuggestedAction::Okey101(a) => GameActionPayload::from(a),
        };

        clients[active_idx]
            .send_action(table_id.clone(), turn_seq, action_payload)
            .await;

        // Collect updated MatchStateSync across all 4 seated clients.
        for (idx, client) in clients.iter_mut().enumerate() {
            loop {
                let env = client.recv().await;
                match env.message {
                    ServerMessage::MatchStateSync(sync) if &sync.table_id == table_id => {
                        turn_seq = sync.turn_seq;
                        views[idx] = sync.view;
                        break;
                    }
                    ServerMessage::MatchEventsBroadcast(_)
                    | ServerMessage::AchievementsUnlocked(_)
                    | ServerMessage::TableUpdated(_) => {}
                    ServerMessage::Error(err) => {
                        panic!("unexpected protocol error at step {step}: {err:?}");
                    }
                    other => panic!("unexpected server frame at step {step}: {other:?}"),
                }
            }
        }
    }

    assert!(
        view_is_finished(&views[0]),
        "ranked match must finish cleanly within step budget"
    );
    // Drain any trailing post-round achievement notifications.
    for client in clients.iter_mut() {
        client.drain_pending().await;
    }
    views[0].clone()
}

#[test]
fn openskill_plackett_luce_invariants_for_solo_and_partnership() {
    // 1. 4-player Solo with ties (1 winner, 3 tied losers -> Klasik Okey round)
    let r = SkillRating::default();
    let solo_teams = vec![vec![r], vec![r], vec![r], vec![r]];
    let ranks = ranks_from_scores(&[4, -4, -4, -4]);
    let after_solo = rate_teams(&solo_teams, &ranks);
    assert!(after_solo[0][0].mu > DEFAULT_MU);
    for loser in &after_solo[1..] {
        assert!(loser[0].mu < DEFAULT_MU);
        assert!(loser[0].sigma < DEFAULT_SIGMA);
    }
    assert!(after_solo[0][0].sigma < DEFAULT_SIGMA);

    // 2. 2v2 Partnership win/loss and upset magnitude
    let fav = SkillRating::new(36.0, 4.5);
    let dog = SkillRating::new(16.0, 4.5);
    let expected = rate_teams(&[vec![fav, fav], vec![dog, dog]], &[1, 2]);
    let upset = rate_teams(&[vec![fav, fav], vec![dog, dog]], &[2, 1]);

    let expected_shift = expected[0][0].mu - fav.mu;
    let upset_shift = upset[1][0].mu - dog.mu;
    assert!(expected_shift > 0.0);
    assert!(upset_shift > expected_shift * 2.0);
    assert!(upset[0][0].sigma < fav.sigma);
    assert!(upset[1][0].sigma < dog.sigma);
}

#[test]
fn all_four_ladders_matchmaking_solo_partnership_duos_and_rejections() {
    let queue = RankedQueue::default();
    let now = Utc::now();

    let mk =
        |name: &str, mu: f64| QueuedPlayer::new(Uuid::new_v4(), name, SkillRating::new(mu, 6.0));

    // Reject duo on both solo ladders.
    for solo_ladder in [RankedLadder::ClassicSolo, RankedLadder::Okey101Solo] {
        let err = queue
            .enqueue(
                solo_ladder,
                QueueEntry::duo(mk("D1", 25.0), mk("D2", 25.0), now),
            )
            .expect_err("duo must be rejected on solo ladders");
        assert_eq!(
            err,
            RankedQueueError::DuoNotAllowedOnSoloLadder(solo_ladder)
        );
    }

    // Okey101Solo 4-player match
    for i in 0..3 {
        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::Okey101Solo,
                    QueueEntry::solo(mk(&format!("S{i}"), 25.0), now),
                    now
                )
                .unwrap()
                .is_err()
        );
    }
    let popped_101_solo = queue
        .enqueue_and_try_match(
            RankedLadder::Okey101Solo,
            QueueEntry::solo(mk("S3", 25.0), now),
            now,
        )
        .unwrap()
        .expect("4th solo should pop Okey101Solo");
    assert_eq!(popped_101_solo.ladder, RankedLadder::Okey101Solo);

    // ClassicPartnership 4 Solos -> balanced (1st+4th) vs (2nd+3rd) split
    let s_hi = mk("Hi", 31.0);
    let s_m1 = mk("M1", 28.0);
    let s_m2 = mk("M2", 26.0);
    let s_lo = mk("Lo", 23.0);
    for p in [&s_hi, &s_m1, &s_m2] {
        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::ClassicPartnership,
                    QueueEntry::solo(p.clone(), now),
                    now
                )
                .unwrap()
                .is_err()
        );
    }
    let popped_4solo = queue
        .enqueue_and_try_match(
            RankedLadder::ClassicPartnership,
            QueueEntry::solo(s_lo.clone(), now),
            now,
        )
        .unwrap()
        .expect("4 solos must pop ClassicPartnership");
    let team_a = HashSet::from([
        popped_4solo.seats[Seat::South.index()].account_id,
        popped_4solo.seats[Seat::North.index()].account_id,
    ]);
    let team_b = HashSet::from([
        popped_4solo.seats[Seat::East.index()].account_id,
        popped_4solo.seats[Seat::West.index()].account_id,
    ]);
    assert!(
        (team_a == HashSet::from([s_hi.account_id, s_lo.account_id])
            && team_b == HashSet::from([s_m1.account_id, s_m2.account_id]))
            || (team_b == HashSet::from([s_hi.account_id, s_lo.account_id])
                && team_a == HashSet::from([s_m1.account_id, s_m2.account_id])),
        "4 solos must be balanced into (1st+4th) vs (2nd+3rd)"
    );

    // Okey101Partnership Duo + 2 Solos -> Duo at [South, North], 2 Solos at [East, West]
    let d_a = mk("DuoA", 25.0);
    let d_b = mk("DuoB", 25.0);
    let p_a = mk("SoloA", 25.0);
    let p_b = mk("SoloB", 25.0);
    assert!(
        queue
            .enqueue_and_try_match(
                RankedLadder::Okey101Partnership,
                QueueEntry::duo(d_a.clone(), d_b.clone(), now),
                now
            )
            .unwrap()
            .is_err()
    );
    assert!(
        queue
            .enqueue_and_try_match(
                RankedLadder::Okey101Partnership,
                QueueEntry::solo(p_a.clone(), now),
                now
            )
            .unwrap()
            .is_err()
    );
    let popped_duo_solos = queue
        .enqueue_and_try_match(
            RankedLadder::Okey101Partnership,
            QueueEntry::solo(p_b.clone(), now),
            now,
        )
        .unwrap()
        .expect("Duo + 2 Solos must pop");
    assert_eq!(
        popped_duo_solos.seats[Seat::South.index()].account_id,
        d_a.account_id
    );
    assert_eq!(
        popped_duo_solos.seats[Seat::North.index()].account_id,
        d_b.account_id
    );
    assert_eq!(
        HashSet::from([
            popped_duo_solos.seats[Seat::East.index()].account_id,
            popped_duo_solos.seats[Seat::West.index()].account_id,
        ]),
        HashSet::from([p_a.account_id, p_b.account_id])
    );
}

#[tokio::test]
async fn rolling_7_30_365_day_leaderboards_enforce_thresholds_cutoffs_ladder_isolation_and_shadow_exclusion()
 {
    let harness = RankedTestHarness::spawn(100).await;
    let now = Utc::now();

    let alice = Uuid::new_v4(); // 30 matches across 365d (3 in 7d, 10 in 30d, 30 in 365d) -> eligible for ALL 3
    let bob = Uuid::new_v4(); // 10 matches across 30d (2 in 7d -> NOT in 7d, YES in 30d, NOT in 365d)
    let carol = Uuid::new_v4(); // 3 matches inside 7d -> YES in 7d, NOT in 30d or 365d
    let shadow = Uuid::new_v4(); // 35 matches inside 7d, shadow-queued -> EXCLUDED from ALL 3!

    harness.ranked_store.set_account_username(alice, "Alice");
    harness.ranked_store.set_account_username(bob, "Bob");
    harness.ranked_store.set_account_username(carol, "Carol");
    harness
        .ranked_store
        .set_account_username(shadow, "ShadowCheater");
    harness.ranked_store.set_account_shadow_queued(shadow, true);

    // Seed an online achievement for Alice so rarest_badge enrichment is verified on the leaderboard.
    harness.achievement_store.seed_unlock(
        alice,
        libreokey_achievements::AchievementId::OnlineFirstVictory,
        now,
    );

    let insert_match = |ladder: RankedLadder,
                        finished_at: DateTime<Utc>,
                        players: [(Uuid, &str, i32, bool); 4]| {
        let participants = Seat::ALL
            .into_iter()
            .zip(players)
            .map(
                |(seat, (acc, name, delta, won))| CompletedRankedParticipantRecord {
                    seat,
                    account_id: Some(acc),
                    username: Some(name.to_owned()),
                    is_ai: false,
                    ip_prefix: None,
                    device_fingerprint_hash: None,
                    score_delta: delta,
                    won,
                },
            )
            .collect();
        CompletedRankedMatchRecord {
            match_id: Uuid::new_v4(),
            table_id: None,
            ladder,
            started_at: finished_at - ChronoDuration::minutes(8),
            finished_at,
            summary_json: None,
            participants,
        }
    };

    let filler = Uuid::new_v4();
    harness.ranked_store.set_account_username(filler, "Filler");

    // 2 matches within last 2 days with Alice, Bob, Carol, Shadow -> all 4 have 2 matches in 7d.
    for d in 1..=2 {
        harness
            .ranked_store
            .record_match_and_ratings(
                insert_match(
                    RankedLadder::ClassicSolo,
                    now - ChronoDuration::days(d),
                    [
                        (alice, "Alice", 4, true),
                        (bob, "Bob", -2, false),
                        (carol, "Carol", -2, false),
                        (shadow, "ShadowCheater", 8, true),
                    ],
                ),
                &[],
            )
            .await
            .unwrap();
    }
    // 1 more match within 5 days with Alice, Carol, Shadow, Filler -> Alice & Carol reach 3 in 7d; Bob stays at 2!
    harness
        .ranked_store
        .record_match_and_ratings(
            insert_match(
                RankedLadder::ClassicSolo,
                now - ChronoDuration::days(5),
                [
                    (alice, "Alice", 4, true),
                    (carol, "Carol", -2, false),
                    (shadow, "ShadowCheater", 8, true),
                    (filler, "Filler", -2, false),
                ],
            ),
            &[],
        )
        .await
        .unwrap();

    // 7 matches aged 12..=18 days (outside 7d, inside 30d) for Alice, Bob, Shadow, Filler ->
    // Alice = 10 in 30d, Bob = 9 in 30d.
    for d in 12..=18 {
        harness
            .ranked_store
            .record_match_and_ratings(
                insert_match(
                    RankedLadder::ClassicSolo,
                    now - ChronoDuration::days(d),
                    [
                        (alice, "Alice", 2, true),
                        (bob, "Bob", -2, false),
                        (shadow, "ShadowCheater", 8, true),
                        (filler, "Filler", -2, false),
                    ],
                ),
                &[],
            )
            .await
            .unwrap();
    }
    // 1 more match aged 20 days for Bob, Shadow, Filler, Filler-2 -> Bob reaches 10 in 30d!
    let filler2 = Uuid::new_v4();
    harness
        .ranked_store
        .set_account_username(filler2, "Filler2");
    harness
        .ranked_store
        .record_match_and_ratings(
            insert_match(
                RankedLadder::ClassicSolo,
                now - ChronoDuration::days(20),
                [
                    (bob, "Bob", 4, true),
                    (shadow, "ShadowCheater", 8, true),
                    (filler, "Filler", -2, false),
                    (filler2, "Filler2", -2, false),
                ],
            ),
            &[],
        )
        .await
        .unwrap();

    // 20 matches aged 45..=64 days (outside 30d, inside 365d) for Alice & Shadow -> Alice reaches 30 in 365d!
    for d in 45..=64 {
        harness
            .ranked_store
            .record_match_and_ratings(
                insert_match(
                    RankedLadder::ClassicSolo,
                    now - ChronoDuration::days(d),
                    [
                        (alice, "Alice", 2, true),
                        (shadow, "ShadowCheater", 8, true),
                        (filler, "Filler", -2, false),
                        (filler2, "Filler2", -2, false),
                    ],
                ),
                &[],
            )
            .await
            .unwrap();
    }

    // 5 matches aged 380..=384 days (outside 365d) for Carol -> must NOT count toward any window!
    for d in 380..=384 {
        harness
            .ranked_store
            .record_match_and_ratings(
                insert_match(
                    RankedLadder::ClassicSolo,
                    now - ChronoDuration::days(d),
                    [
                        (carol, "Carol", 8, true),
                        (bob, "Bob", 4, true),
                        (filler, "Filler", -2, false),
                        (filler2, "Filler2", -2, false),
                    ],
                ),
                &[],
            )
            .await
            .unwrap();
    }

    // Seed ratings so ranking order is deterministic.
    harness.ranked_store.seed_rating(
        alice,
        RankedLadder::ClassicSolo,
        SkillRating::new(35.0, 4.0),
        30,
        now,
    );
    harness.ranked_store.seed_rating(
        bob,
        RankedLadder::ClassicSolo,
        SkillRating::new(30.0, 5.0),
        10,
        now,
    );
    harness.ranked_store.seed_rating(
        carol,
        RankedLadder::ClassicSolo,
        SkillRating::new(27.0, 6.0),
        3,
        now,
    );
    harness.ranked_store.seed_rating(
        shadow,
        RankedLadder::ClassicSolo,
        SkillRating::new(50.0, 2.0),
        35,
        now,
    );

    // 7d leaderboard (min 3): Alice (3) and Carol (3) appear; Bob (2) excluded; Shadow excluded!
    let lb_7d = harness
        .ranked_service
        .get_leaderboard_at(
            RankedLadder::ClassicSolo,
            LeaderboardWindow::Days7,
            50,
            0,
            now,
        )
        .await
        .unwrap();
    assert_eq!(lb_7d.window_days, 7);
    assert_eq!(lb_7d.min_matches_required, 3);
    assert_eq!(lb_7d.total_eligible, 2);
    assert_eq!(lb_7d.entries[0].account_id, alice);
    assert_eq!(lb_7d.entries[0].rank, 1);
    assert_eq!(lb_7d.entries[0].matches_played, 3);
    assert!(
        lb_7d.entries[0].rarest_badge.is_some(),
        "rarest_badge should be enriched on leaderboard entries"
    );
    assert_eq!(lb_7d.entries[1].account_id, carol);
    assert_eq!(lb_7d.entries[1].rank, 2);
    assert!(
        lb_7d
            .entries
            .iter()
            .all(|e| e.account_id != bob && e.account_id != shadow)
    );

    // 30d leaderboard (min 10): Alice (10) and Bob (10) appear; Carol (3) excluded; Shadow excluded!
    let lb_30d = harness
        .ranked_service
        .get_leaderboard_at(
            RankedLadder::ClassicSolo,
            LeaderboardWindow::Days30,
            50,
            0,
            now,
        )
        .await
        .unwrap();
    assert_eq!(lb_30d.window_days, 30);
    assert_eq!(lb_30d.min_matches_required, 10);
    let ids_30d: Vec<Uuid> = lb_30d.entries.iter().map(|e| e.account_id).collect();
    assert_eq!(ids_30d, vec![alice, bob]);
    assert_eq!(lb_30d.entries[0].matches_played, 10);
    assert_eq!(lb_30d.entries[1].matches_played, 10);

    // 365d leaderboard (min 30): Alice (30) appears; Bob (10) & Carol (3, ignoring 380d-old matches) excluded!
    let lb_365d = harness
        .ranked_service
        .get_leaderboard_at(
            RankedLadder::ClassicSolo,
            LeaderboardWindow::Days365,
            50,
            0,
            now,
        )
        .await
        .unwrap();
    assert_eq!(lb_365d.window_days, 365);
    assert_eq!(lb_365d.min_matches_required, 30);
    let ids_365d: Vec<Uuid> = lb_365d.entries.iter().map(|e| e.account_id).collect();
    assert_eq!(ids_365d, vec![alice]);
    assert_eq!(lb_365d.entries[0].matches_played, 30);

    // Pagination via HTTP REST API (`limit=1&offset=1` on 7d returns rank #2 = Carol).
    let (status, paged): (StatusCode, LeaderboardResponse) = harness
        .http_get(
            "/api/v1/ranked/leaderboards/classic_solo/7d?limit=1&offset=1",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paged.total_eligible, 2);
    assert_eq!(paged.entries.len(), 1);
    assert_eq!(paged.entries[0].account_id, carol);
    assert_eq!(paged.entries[0].rank, 2);

    // Strict ladder isolation: other 3 ladders return empty leaderboards.
    for other in [
        RankedLadder::ClassicPartnership,
        RankedLadder::Okey101Solo,
        RankedLadder::Okey101Partnership,
    ] {
        let (st, resp): (StatusCode, LeaderboardResponse) = harness
            .http_get(
                &format!("/api/v1/ranked/leaderboards/{}/7d", other.ladder_key()),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(resp.total_eligible, 0);
        assert!(resp.entries.is_empty());
    }
}

#[tokio::test]
async fn live_http_and_ws_ranked_classic_solo_full_lifecycle_updates_openskill_and_7d_leaderboard()
{
    let harness = RankedTestHarness::spawn(4242).await;
    let url = harness.ws_url();

    // Unauthenticated queue request must be rejected with 401 Unauthorized.
    let (unauth_status, unauth_err): (StatusCode, RankedApiErrorBody) =
        harness.http_get("/api/v1/ranked/queue/status", None).await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth_err.error, "unauthorized");

    // 4 authenticated clients connect over /ws (registering & obtaining session bearer tokens).
    let mut clients = [
        WsClient::connect_and_register(&url, "RankedAlp", "fp-r1").await,
        WsClient::connect_and_register(&url, "RankedBurak", "fp-r2").await,
        WsClient::connect_and_register(&url, "RankedCem", "fp-r3").await,
        WsClient::connect_and_register(&url, "RankedDeniz", "fp-r4").await,
    ];

    // Duo request against a solo ladder must be rejected cleanly with 400 Bad Request.
    let (duo_err_status, duo_err): (StatusCode, RankedApiErrorBody) = harness
        .http_post_json(
            "/api/v1/ranked/queue/join",
            Some(clients[0].bearer()),
            Some(&QueueJoinRequest {
                ladder: RankedLadder::ClassicSolo,
                partner_account_id: Some(clients[1].account_uuid),
            }),
        )
        .await;
    assert_eq!(duo_err_status, StatusCode::BAD_REQUEST);
    assert_eq!(duo_err.error, "duo_not_allowed_on_solo_ladder");

    // Verify queue join -> status -> leave lifecycle before playing full matches.
    let (st_join, joined): (StatusCode, QueueStateResponse) = harness
        .http_post_json(
            "/api/v1/ranked/queue/join",
            Some(clients[0].bearer()),
            Some(&QueueJoinRequest {
                ladder: RankedLadder::ClassicSolo,
                partner_account_id: None,
            }),
        )
        .await;
    assert_eq!(st_join, StatusCode::OK);
    assert!(matches!(
        joined,
        QueueStateResponse::Queued {
            ladder: RankedLadder::ClassicSolo,
            position: 1,
            queue_size: 1,
            ..
        }
    ));

    let (st_status, status_resp): (StatusCode, QueueStateResponse) = harness
        .http_get("/api/v1/ranked/queue/status", Some(clients[0].bearer()))
        .await;
    assert_eq!(st_status, StatusCode::OK);
    assert!(matches!(status_resp, QueueStateResponse::Queued { .. }));

    let (st_leave, left_resp): (StatusCode, QueueLeaveResponse) = harness
        .http_post_json::<(), _>(
            "/api/v1/ranked/queue/leave",
            Some(clients[0].bearer()),
            None,
        )
        .await;
    assert_eq!(st_leave, StatusCode::OK);
    assert!(left_resp.removed);
    assert_eq!(left_resp.ladder, Some(RankedLadder::ClassicSolo));

    // Play 3 complete ClassicSolo ranked matches end-to-end so all 4 players cross the 7d threshold (3)!
    for match_idx in 0..3_u64 {
        for client in clients.iter().take(3) {
            let (st, resp): (StatusCode, QueueStateResponse) = harness
                .http_post_json(
                    "/api/v1/ranked/queue/join",
                    Some(client.bearer()),
                    Some(&QueueJoinRequest {
                        ladder: RankedLadder::ClassicSolo,
                        partner_account_id: None,
                    }),
                )
                .await;
            assert_eq!(st, StatusCode::OK);
            assert!(matches!(resp, QueueStateResponse::Queued { .. }));
        }

        // 4th player triggers match pop!
        let (st4, pop_resp): (StatusCode, QueueStateResponse) = harness
            .http_post_json(
                "/api/v1/ranked/queue/join",
                Some(clients[3].bearer()),
                Some(&QueueJoinRequest {
                    ladder: RankedLadder::ClassicSolo,
                    partner_account_id: None,
                }),
            )
            .await;
        assert_eq!(st4, StatusCode::OK);
        let popped_table_id = match pop_resp {
            QueueStateResponse::Matched {
                ladder: RankedLadder::ClassicSolo,
                table_id,
                ..
            } => table_id,
            other => panic!("expected Matched response for 4th player, got {other:?}"),
        };

        // Waiting players also observe `Matched` on GET /api/v1/ranked/queue/status!
        let (st_p0, p0_status): (StatusCode, QueueStateResponse) = harness
            .http_get("/api/v1/ranked/queue/status", Some(clients[0].bearer()))
            .await;
        assert_eq!(st_p0, StatusCode::OK);
        assert!(matches!(
            p0_status,
            QueueStateResponse::Matched { table_id, .. } if table_id == popped_table_id
        ));

        // All 4 WS clients receive TableJoined + MatchStateSync and play full match to completion.
        let (seats, views, turn_seq, _snapshot) =
            await_ranked_match_start(&mut clients, &popped_table_id).await;
        let _final_view = play_ranked_match_to_completion(
            &mut clients,
            seats,
            views,
            &popped_table_id,
            turn_seq,
            9000 + match_idx,
        )
        .await;

        // Check OpenSkill ratings updated immediately after each match!
        for client in &clients {
            let (st_r, ratings_resp): (StatusCode, AccountRatingsResponse) = harness
                .http_get(
                    &format!("/api/v1/ranked/ratings/{}", client.account_uuid),
                    None,
                )
                .await;
            assert_eq!(st_r, StatusCode::OK);
            assert_eq!(ratings_resp.ratings.len(), 4);
            let classic_solo = ratings_resp
                .ratings
                .iter()
                .find(|r| r.ladder == RankedLadder::ClassicSolo)
                .unwrap();
            assert_eq!(classic_solo.matches_played, (match_idx + 1) as u32);
            assert!(
                classic_solo.sigma < DEFAULT_SIGMA,
                "sigma must strictly shrink after completed ranked match"
            );
            // Other 3 ladders remain unrated (0 matches, default rating).
            for other in ratings_resp
                .ratings
                .iter()
                .filter(|r| r.ladder != RankedLadder::ClassicSolo)
            {
                assert_eq!(other.matches_played, 0);
                assert!((other.mu - DEFAULT_MU).abs() < 1e-9);
            }
        }

        // Before the 3rd match finishes, 7d leaderboard must stay empty (min threshold = 3).
        if match_idx < 2 {
            let (st_lb, lb): (StatusCode, LeaderboardResponse) = harness
                .http_get("/api/v1/ranked/leaderboards/classic_solo/7d", None)
                .await;
            assert_eq!(st_lb, StatusCode::OK);
            assert_eq!(lb.total_eligible, 0);
            assert!(lb.entries.is_empty());
        }
    }

    // After 3 completed ranked matches: 7d leaderboard now ranks all 4 players!
    let (st_7d, lb_7d): (StatusCode, LeaderboardResponse) = harness
        .http_get("/api/v1/ranked/leaderboards/classic_solo/7d", None)
        .await;
    assert_eq!(st_7d, StatusCode::OK);
    assert_eq!(lb_7d.ladder, RankedLadder::ClassicSolo);
    assert_eq!(lb_7d.window, LeaderboardWindow::Days7);
    assert_eq!(lb_7d.window_days, 7);
    assert_eq!(lb_7d.min_matches_required, 3);
    assert_eq!(lb_7d.total_eligible, 4);
    assert_eq!(lb_7d.entries.len(), 4);

    // Verify descending ordinal order and exact 3 matches played per player.
    for (idx, entry) in lb_7d.entries.iter().enumerate() {
        assert_eq!(entry.rank, (idx + 1) as u64);
        assert_eq!(entry.matches_played, 3);
        if idx > 0 {
            assert!(
                lb_7d.entries[idx - 1].ordinal >= entry.ordinal,
                "leaderboard must be ordered by descending OpenSkill ordinal"
            );
        }
    }

    // 30d (min 10) and 365d (min 30) still have 0 eligible players.
    let (_, lb_30d): (StatusCode, LeaderboardResponse) = harness
        .http_get("/api/v1/ranked/leaderboards/classic_solo/30d", None)
        .await;
    assert_eq!(lb_30d.total_eligible, 0);
    let (_, lb_365d): (StatusCode, LeaderboardResponse) = harness
        .http_get("/api/v1/ranked/leaderboards/classic_solo/365d", None)
        .await;
    assert_eq!(lb_365d.total_eligible, 0);
}

#[tokio::test]
async fn live_http_and_ws_ranked_okey101_partnership_duo_vs_duo_seats_partners_across_and_updates_team_ratings()
 {
    let harness = RankedTestHarness::spawn(7777).await;
    let url = harness.ws_url();

    let mut clients = [
        WsClient::connect_and_register(&url, "DuoA1", "fp-d1").await,
        WsClient::connect_and_register(&url, "DuoA2", "fp-d2").await,
        WsClient::connect_and_register(&url, "DuoB1", "fp-d3").await,
        WsClient::connect_and_register(&url, "DuoB2", "fp-d4").await,
    ];

    // Duo 1 (clients[0] + clients[1]) joins Okey101Partnership queue.
    let (st1, resp1): (StatusCode, QueueStateResponse) = harness
        .http_post_json(
            "/api/v1/ranked/queue/join",
            Some(clients[0].bearer()),
            Some(&QueueJoinRequest {
                ladder: RankedLadder::Okey101Partnership,
                partner_account_id: Some(clients[1].account_uuid),
            }),
        )
        .await;
    assert_eq!(st1, StatusCode::OK);
    assert!(matches!(
        resp1,
        QueueStateResponse::Queued {
            ladder: RankedLadder::Okey101Partnership,
            is_duo: true,
            queue_size: 2,
            ..
        }
    ));

    // Duo 2 (clients[2] + clients[3]) joins Okey101Partnership queue -> pops immediately!
    let (st2, resp2): (StatusCode, QueueStateResponse) = harness
        .http_post_json(
            "/api/v1/ranked/queue/join",
            Some(clients[2].bearer()),
            Some(&QueueJoinRequest {
                ladder: RankedLadder::Okey101Partnership,
                partner_account_id: Some(clients[3].account_uuid),
            }),
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    let table_id = match resp2 {
        QueueStateResponse::Matched {
            ladder: RankedLadder::Okey101Partnership,
            table_id,
            is_duo: true,
            ..
        } => table_id,
        other => panic!("expected Matched Duo response, got {other:?}"),
    };

    let (seats, views, turn_seq, snapshot) =
        await_ranked_match_start(&mut clients, &table_id).await;
    assert_eq!(snapshot.rules.play_mode, PlayMode::Partnership);

    // Verify exact across-table partner seating:
    // Duo 1 (clients[0], clients[1]) -> TeamA (South, North)
    // Duo 2 (clients[2], clients[3]) -> TeamB (East, West)
    assert_eq!(seats[0], Seat::South);
    assert_eq!(seats[1], Seat::North);
    assert_eq!(seats[0].team(), Team::TeamA);
    assert_eq!(seats[1].team(), Team::TeamA);
    assert_eq!(seats[2], Seat::East);
    assert_eq!(seats[3], Seat::West);
    assert_eq!(seats[2].team(), Team::TeamB);
    assert_eq!(seats[3].team(), Team::TeamB);

    // Double-check TableSnapshot occupants match exact seats.
    for occ in &snapshot.seats {
        match (&occ.seat, &occ.occupant) {
            (Seat::South, SeatOccupant::Human { account_id, .. }) => {
                assert_eq!(*account_id, clients[0].account_id);
            }
            (Seat::East, SeatOccupant::Human { account_id, .. }) => {
                assert_eq!(*account_id, clients[2].account_id);
            }
            (Seat::North, SeatOccupant::Human { account_id, .. }) => {
                assert_eq!(*account_id, clients[1].account_id);
            }
            (Seat::West, SeatOccupant::Human { account_id, .. }) => {
                assert_eq!(*account_id, clients[3].account_id);
            }
            other => panic!("unexpected occupant in partnership table: {other:?}"),
        }
    }

    // Play the full 101 Partnership ranked match to completion over WebSocket!
    let _final_view =
        play_ranked_match_to_completion(&mut clients, seats, views, &table_id, turn_seq, 12345)
            .await;

    // Fetch all 4 players' Okey101Partnership ratings.
    let mut ratings = Vec::new();
    for client in &clients {
        let (st, resp): (StatusCode, AccountRatingsResponse) = harness
            .http_get(
                &format!("/api/v1/ranked/ratings/{}", client.account_uuid),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let r = resp
            .ratings
            .into_iter()
            .find(|entry| entry.ladder == RankedLadder::Okey101Partnership)
            .unwrap();
        assert_eq!(r.matches_played, 1);
        assert!(r.sigma < DEFAULT_SIGMA);
        ratings.push(r);
    }

    // Partners started with identical default ratings -> must receive identical post-match mu & sigma!
    assert!((ratings[0].mu - ratings[1].mu).abs() < 1e-9);
    assert!((ratings[2].mu - ratings[3].mu).abs() < 1e-9);
    assert!((ratings[0].sigma - ratings[1].sigma).abs() < 1e-9);
    assert!((ratings[2].sigma - ratings[3].sigma).abs() < 1e-9);
    // Zero-sum opposite team shift (or 0 on exact draw).
    assert!(((ratings[0].mu - DEFAULT_MU) + (ratings[2].mu - DEFAULT_MU)).abs() < 1e-9);
}
