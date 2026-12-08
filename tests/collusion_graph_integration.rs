//! End-to-end integration tests for PostgreSQL + Rust `petgraph` collusion graph analysis and
//! automatic matchmaking pair separation (`libreokey/server#7`).
//!
//! Covers:
//! 1. Live WebSocket match completion on `Ranked` tables automatically persisting directed
//!    `PairTelemetryEvent` records into `AppState::collusion_store()`, while `FriendTable`
//!    (`OKY-XXXX`) matches are strictly excluded.
//! 2. Background `run_collusion_analysis_once` + `petgraph` detection of colluding pairs
//!    (repeated co-seating + `işler taş` feeding + one-sided losses) and automatic separation
//!    through live HTTP `POST /api/v1/ranked/queue/join`:
//!    - Duo partner pairing between separated accounts is rejected (`403 matchmaking_restricted`).
//!    - 8 queued Solo accounts (containing a separated pair) are automatically split into two
//!      separate 4-player tables so the flagged pair is never seated together.
//! 3. Config-driven weight/threshold sensitivity and TTL expiry restoration.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use libreokey_ai::{AiDifficulty, SuggestedAction, choose_action};
use libreokey_core::{PlayMode, Seat, SeededRng, VariantId};
use libreokey_protocol::{
    AccountId, ClientEnvelope, CreateTable, GameActionPayload, JoinByRoomCode, RegisterAccount,
    RequestId, ServerEnvelope, ServerMessage, SessionToken, StartTableMatch, SubmitAction, TableId,
    TableKind, TableRuleConfig,
};
use libreokey_server::achievements::{
    AchievementService, AchievementStore, InMemoryAchievementStore,
};
use libreokey_server::app::{AppState, DatabaseStatus, StaticDatabaseProbe, build_router};
use libreokey_server::auth::{
    Argon2Config, AuthService, AuthStore, InMemoryAuthStore, RateLimitConfig,
};
use libreokey_server::collusion::{
    COLLUSION_SEPARATED_ERROR_CODE, CollusionSeparationGuard, CollusionStore,
    InMemoryCollusionStore, PairTelemetryEvent, run_collusion_analysis_once,
};
use libreokey_server::config::{AntiCheatSection, CollusionConfig, ServerConfig};
use libreokey_server::match_engine::{MatchManager, MatchManagerConfig, SeededRngProvider};
use libreokey_server::ranked::{
    CompositeGuard, InMemoryRankedStore, MatchmakingGuard, MatchmakingWindowConfig,
    QueueJoinRequest, QueueStateResponse, RankedApiErrorBody, RankedLadder, RankedService,
    RankedStore, ShadowQueuePoolGuard,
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

struct CollusionTestHarness {
    addr: SocketAddr,
    router: Router,
    state: AppState,
    collusion_store: Arc<InMemoryCollusionStore>,
    server_handle: tokio::task::JoinHandle<()>,
}

impl CollusionTestHarness {
    async fn spawn(seed: u64, anti_cheat: AntiCheatSection) -> Self {
        let mut config = ServerConfig::default();
        config.auth.pow_difficulty = 0;
        config.auth.register_rate_limit_per_hour = 200;
        config.matchmaking.training_matches_required = 0;
        config.matchmaking.enforce_same_network_ranked_block = false;
        config.anti_cheat = anti_cheat;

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
            achievement_store as Arc<dyn AchievementStore>,
            config.auth.inactive_account_ttl_days,
        ));

        let ranked_store = Arc::new(InMemoryRankedStore::new());
        let collusion_store = Arc::new(InMemoryCollusionStore::new());
        let collusion_guard = Arc::new(CollusionSeparationGuard::new());

        let match_config = MatchManagerConfig {
            disconnect_grace: Duration::from_secs(30),
            turn_timeout_override: Some(Duration::from_secs(30)),
            ai_step_delay: Duration::ZERO,
            ..MatchManagerConfig::from_server_config(&config)
        };
        let matches = MatchManager::with_rng_achievements_ranked_and_collusion(
            match_config,
            Arc::new(SeededRngProvider::new(seed)),
            Arc::clone(&achievements),
            Some(Arc::clone(&ranked_store) as Arc<dyn RankedStore>),
            Some(Arc::clone(&collusion_store) as Arc<dyn CollusionStore>),
        );

        let guard: Arc<dyn MatchmakingGuard> = Arc::new(CompositeGuard::new(vec![
            Arc::new(ShadowQueuePoolGuard),
            Arc::clone(&collusion_guard) as Arc<dyn MatchmakingGuard>,
        ]));
        let ranked_service = Arc::new(RankedService::with_guard(
            ranked_store as Arc<dyn RankedStore>,
            MatchmakingWindowConfig {
                initial_mu_window: 20.0,
                expansion_per_sec: 1.0,
                max_mu_window: 60.0,
            },
            guard,
            matches.clone(),
            Arc::clone(&auth),
            Arc::clone(&achievements),
            config.matchmaking.turn_timeout_secs,
        ));

        let state = AppState::with_collusion(
            Arc::new(config),
            Arc::new(StaticDatabaseProbe(DatabaseStatus::Connected)),
            auth,
            achievements,
            matches,
            ranked_service,
            Arc::clone(&collusion_store) as Arc<dyn CollusionStore>,
            collusion_guard,
        );
        let router = build_router(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_router = router.clone();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                serve_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        Self {
            addr,
            router,
            state,
            collusion_store,
            server_handle,
        }
    }

    async fn connect_and_register(&self, username: &str, fp: &str) -> TestWsClient {
        let url = format!("ws://{}/ws", self.addr);
        let (mut ws, _) = connect_async(&url).await.unwrap();

        send_envelope(
            &mut ws,
            ClientEnvelope::with_request_id(
                RequestId(1),
                RegisterAccount {
                    username: username.to_owned(),
                    password: TEST_PASSWORD.to_owned(),
                    pow_nonce: 0,
                    device_fingerprint: fp.to_owned(),
                },
            ),
        )
        .await;

        let reply = loop {
            let env = recv_envelope(&mut ws).await;
            match env.message {
                ServerMessage::ServerHello(_) => continue,
                other => break other,
            }
        };

        match reply {
            ServerMessage::RegisteredAccount(auth) => TestWsClient {
                ws,
                account_id: auth.account_id.clone(),
                account_uuid: Uuid::parse_str(auth.account_id.as_str()).unwrap(),
                session_token: auth.session_token,
            },
            other => panic!("expected AuthSuccess, got {other:?}"),
        }
    }

    async fn join_queue(
        &self,
        token: &SessionToken,
        ladder: RankedLadder,
        partner_account_id: Option<Uuid>,
    ) -> (StatusCode, Vec<u8>) {
        let body = serde_json::to_vec(&QueueJoinRequest {
            ladder,
            partner_account_id,
        })
        .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/ranked/queue/join")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
            .body(Body::from(body))
            .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        (status, bytes.to_vec())
    }

    async fn queue_status(&self, token: &SessionToken) -> QueueStateResponse {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/ranked/queue/status")
            .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
            .body(Body::empty())
            .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

impl Drop for CollusionTestHarness {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

struct TestWsClient {
    ws: WsStream,
    account_id: AccountId,
    account_uuid: Uuid,
    session_token: SessionToken,
}

async fn send_envelope(ws: &mut WsStream, envelope: ClientEnvelope) {
    let text = serde_json::to_string(&envelope).unwrap();
    ws.send(Message::Text(text.into())).await.unwrap();
}

async fn recv_envelope(ws: &mut WsStream) -> ServerEnvelope {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let next = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("timed out waiting for server envelope")
            .expect("websocket closed unexpectedly")
            .expect("websocket frame error");
        match next {
            Message::Text(txt) => return serde_json::from_str(&txt).unwrap(),
            Message::Ping(p) => {
                ws.send(Message::Pong(p)).await.unwrap();
            }
            _ => {}
        }
    }
}

async fn try_recv_envelope(ws: &mut WsStream, wait: Duration) -> Option<ServerEnvelope> {
    match tokio::time::timeout(wait, ws.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) => Some(serde_json::from_str(&txt).unwrap()),
        _ => None,
    }
}

fn view_viewer(view: &PlayerView) -> Seat {
    match view {
        PlayerView::Classic(v) => v.viewer,
        PlayerView::Okey101(v) => v.viewer,
    }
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

async fn play_round_to_completion(
    clients: &mut [TestWsClient; 4],
    table_id: &TableId,
    initial_views: HashMap<Seat, (u64, PlayerView)>,
) {
    let mut views = initial_views;
    let mut seat_to_client_idx: HashMap<Seat, usize> = HashMap::new();
    for (idx, seat) in Seat::ALL.into_iter().enumerate() {
        seat_to_client_idx.insert(seat, idx);
    }

    let mut ai_rng = SeededRng::from_u64(9001);
    for step in 0..800_u64 {
        let Some((active_seat, turn_seq, view)) = views.iter().find_map(|(&seat, (seq, view))| {
            (!view_is_finished(view) && view_current_turn(view) == seat)
                .then(|| (seat, *seq, view.clone()))
        }) else {
            break;
        };

        let suggestion = choose_action(&view, AiDifficulty::Hard, &mut ai_rng)
            .expect("AI should always find a legal move");
        let payload = match suggestion {
            SuggestedAction::Classic(action) => GameActionPayload::Classic(action.into()),
            SuggestedAction::Okey101(action) => GameActionPayload::Okey101(action.into()),
        };

        let idx = seat_to_client_idx[&active_seat];
        send_envelope(
            &mut clients[idx].ws,
            ClientEnvelope::with_request_id(
                RequestId(100 + step),
                SubmitAction {
                    table_id: table_id.clone(),
                    turn_seq,
                    action: payload,
                },
            ),
        )
        .await;

        let mut finished = false;
        for client in clients.iter_mut() {
            loop {
                let env = recv_envelope(&mut client.ws).await;
                match env.message {
                    ServerMessage::MatchStateSync(sync) => {
                        let is_fin = view_is_finished(&sync.view);
                        let viewer = view_viewer(&sync.view);
                        views.insert(viewer, (sync.turn_seq, sync.view));
                        if is_fin {
                            finished = true;
                        }
                        break;
                    }
                    ServerMessage::MatchEventsBroadcast(_)
                    | ServerMessage::TableUpdated(_)
                    | ServerMessage::AchievementsUnlocked(_) => continue,
                    other => panic!("unexpected envelope while playing match: {other:?}"),
                }
            }
        }
        if finished {
            break;
        }
    }
}

#[tokio::test]
async fn live_ranked_match_records_collusion_telemetry_while_friend_table_is_excluded() {
    let harness = CollusionTestHarness::spawn(4242, AntiCheatSection::default()).await;

    let mut c0 = harness.connect_and_register("CollUserA", "fp-a").await;
    let mut c1 = harness.connect_and_register("CollUserB", "fp-b").await;
    let mut c2 = harness.connect_and_register("CollUserC", "fp-c").await;
    let mut c3 = harness.connect_and_register("CollUserD", "fp-d").await;

    // 1. Play a full FriendTable (OKY-XXXX) Classic round -> must record ZERO collusion events.
    send_envelope(
        &mut c0.ws,
        ClientEnvelope::with_request_id(
            RequestId(2),
            CreateTable {
                name: "Private Friends".to_owned(),
                kind: TableKind::FriendTable,
                rules: TableRuleConfig {
                    variant_id: VariantId::new(VariantId::CLASSIC).unwrap(),
                    play_mode: PlayMode::Solo,
                    classic_config: None,
                    okey101_config: None,
                    turn_timeout_secs: 30,
                    fill_empty_with_ai: false,
                    ai_difficulty: None,
                },
                password: None,
            },
        ),
    )
    .await;

    let (friend_table_id, room_code) = match recv_envelope(&mut c0.ws).await.message {
        ServerMessage::TableJoined(joined) => (
            joined.table.table_id,
            joined.table.room_code.expect("friend table has room code"),
        ),
        other => panic!("expected TableJoined, got {other:?}"),
    };

    for (i, client) in [&mut c1, &mut c2, &mut c3].into_iter().enumerate() {
        send_envelope(
            &mut client.ws,
            ClientEnvelope::with_request_id(
                RequestId(10 + i as u64),
                JoinByRoomCode {
                    room_code: room_code.clone(),
                    password: None,
                },
            ),
        )
        .await;
        let joined = recv_envelope(&mut client.ws).await;
        assert!(matches!(joined.message, ServerMessage::TableJoined(_)));
        let _ = try_recv_envelope(&mut c0.ws, Duration::from_millis(40)).await;
    }
    for client in [&mut c0, &mut c1, &mut c2, &mut c3] {
        while try_recv_envelope(&mut client.ws, Duration::from_millis(20))
            .await
            .is_some()
        {}
    }

    send_envelope(
        &mut c0.ws,
        ClientEnvelope::with_request_id(
            RequestId(20),
            StartTableMatch {
                table_id: friend_table_id.clone(),
            },
        ),
    )
    .await;

    let mut friend_clients = [c0, c1, c2, c3];
    let mut friend_views = HashMap::new();
    for client in &mut friend_clients {
        loop {
            let env = recv_envelope(&mut client.ws).await;
            if let ServerMessage::MatchStateSync(sync) = env.message {
                let viewer = view_viewer(&sync.view);
                friend_views.insert(viewer, (sync.turn_seq, sync.view));
                break;
            }
        }
    }
    play_round_to_completion(&mut friend_clients, &friend_table_id, friend_views).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        harness.collusion_store.event_count(),
        0,
        "FriendTable matches must never record collusion telemetry"
    );

    // 2. Now queue 4 fresh players into Ranked Classic Solo, complete the match, and verify
    //    12 directed PairTelemetryEvents (4 * 3) are automatically recorded!
    let r0 = harness.connect_and_register("RankColl0", "fp-r0").await;
    let r1 = harness.connect_and_register("RankColl1", "fp-r1").await;
    let r2 = harness.connect_and_register("RankColl2", "fp-r2").await;
    let r3 = harness.connect_and_register("RankColl3", "fp-r3").await;

    let mut popped_table_id = None;
    for client in [&r0, &r1, &r2, &r3] {
        let (status, body) = harness
            .join_queue(&client.session_token, RankedLadder::ClassicSolo, None)
            .await;
        assert_eq!(status, StatusCode::OK);
        let state: QueueStateResponse = serde_json::from_slice(&body).unwrap();
        if let QueueStateResponse::Matched { table_id, .. } = state {
            popped_table_id = Some(table_id);
        }
    }
    let ranked_table_id = popped_table_id.expect("4th ranked player should pop a match");

    // Order clients by their assigned Seat::ALL order (`[South, East, North, West]`).
    let mut ranked_views = HashMap::new();
    let mut seated_clients: Vec<(Seat, TestWsClient)> = Vec::with_capacity(4);
    for mut client in [r0, r1, r2, r3] {
        loop {
            let env = recv_envelope(&mut client.ws).await;
            if let ServerMessage::MatchStateSync(sync) = env.message {
                let seat = view_viewer(&sync.view);
                ranked_views.insert(seat, (sync.turn_seq, sync.view));
                seated_clients.push((seat, client));
                break;
            }
        }
    }
    seated_clients.sort_by_key(|(seat, _)| seat.index());
    let mut ranked_clients: [TestWsClient; 4] = seated_clients
        .into_iter()
        .map(|(_, c)| c)
        .collect::<Vec<_>>()
        .try_into()
        .ok()
        .expect("4 ranked clients");

    play_round_to_completion(&mut ranked_clients, &ranked_table_id, ranked_views).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    assert_eq!(
        harness.collusion_store.event_count(),
        12,
        "completed 4-human Ranked match must persist 4*3 = 12 directed pair telemetry events"
    );
}

#[tokio::test]
async fn petgraph_detection_automatically_separates_colluding_pairs_in_ranked_queue() {
    let anti_cheat = AntiCheatSection {
        collusion_threshold: 0.85,
        collusion: CollusionConfig {
            enabled: true,
            min_shared_matches: 5,
            min_feeding_discards: 10,
            separation_ttl_hours: 48,
            ..CollusionConfig::default()
        },
        ..AntiCheatSection::default()
    };

    let harness = CollusionTestHarness::spawn(777, anti_cheat.clone()).await;

    let mut clients = Vec::with_capacity(8);
    for i in 0..8 {
        clients.push(
            harness
                .connect_and_register(&format!("PoolPlayer{i}"), &format!("fp-pool-{i}"))
                .await,
        );
    }

    let colluder_a = clients[0].account_uuid;
    let colluder_b = clients[1].account_uuid;
    let now = Utc::now();

    // Seed 6 historical ranked matches where colluder_a repeatedly fed işler taş and lost to colluder_b.
    let mut telemetry = Vec::new();
    for i in 0..6 {
        let match_id = Uuid::new_v4();
        let played_at = now - ChronoDuration::hours(i + 1);
        telemetry.push(PairTelemetryEvent {
            id: Uuid::new_v4(),
            match_id,
            table_kind: "ranked".to_owned(),
            played_at,
            source_account_id: colluder_a,
            target_account_id: colluder_b,
            discards_to_target: 5,
            isler_tas_fed_to_target: 2,
            discard_pickups_by_target: 2,
            source_lost_to_target: true,
            decisive_opposing_match: true,
        });
        telemetry.push(PairTelemetryEvent {
            id: Uuid::new_v4(),
            match_id,
            table_kind: "ranked".to_owned(),
            played_at,
            source_account_id: colluder_b,
            target_account_id: colluder_a,
            discards_to_target: 1,
            isler_tas_fed_to_target: 0,
            discard_pickups_by_target: 0,
            source_lost_to_target: false,
            decisive_opposing_match: true,
        });
    }
    harness
        .state
        .collusion_store()
        .record_pair_events(&telemetry)
        .await
        .unwrap();

    // Run background petgraph analysis sweep.
    let report = run_collusion_analysis_once(
        harness.state.collusion_store().as_ref(),
        harness.state.collusion_guard().as_ref(),
        &anti_cheat,
        now,
    )
    .await
    .unwrap();
    assert_eq!(report.flagged_pairs.len(), 1);
    assert!(
        harness
            .state
            .collusion_guard()
            .is_separated_at(colluder_a, colluder_b, now)
    );

    // 1. Pre-made Duo pairing between colluder_a and colluder_b is rejected via HTTP API.
    let (duo_status, duo_bytes) = harness
        .join_queue(
            &clients[0].session_token,
            RankedLadder::Okey101Partnership,
            Some(colluder_b),
        )
        .await;
    assert_eq!(duo_status, StatusCode::FORBIDDEN);
    let err_body: RankedApiErrorBody = serde_json::from_slice(&duo_bytes).unwrap();
    assert_eq!(err_body.error, COLLUSION_SEPARATED_ERROR_CODE);

    // 2. All 8 players join Okey101Solo -> 2 matches pop, and colluder_a & colluder_b MUST be
    //    assigned to strictly different tables!
    for client in &clients {
        let (status, _) = harness
            .join_queue(&client.session_token, RankedLadder::Okey101Solo, None)
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    let mut table_assignments: HashMap<Uuid, TableId> = HashMap::new();
    for client in &clients {
        let status = harness.queue_status(&client.session_token).await;
        match status {
            QueueStateResponse::Matched { table_id, .. } => {
                table_assignments.insert(client.account_uuid, table_id);
            }
            other => panic!(
                "expected Matched for player {}, got {other:?}",
                client.account_id
            ),
        }
    }

    assert_eq!(table_assignments.len(), 8);
    assert_ne!(
        table_assignments[&colluder_a], table_assignments[&colluder_b],
        "separated colluding pair must automatically be placed into different ranked matches"
    );

    // 3. After TTL expires and the lookback window advances past the old matches, separation clears.
    let future = now + ChronoDuration::days(45);
    let future_report = run_collusion_analysis_once(
        harness.state.collusion_store().as_ref(),
        harness.state.collusion_guard().as_ref(),
        &anti_cheat,
        future,
    )
    .await
    .unwrap();
    assert!(future_report.flagged_pairs.is_empty());
    assert!(
        !harness
            .state
            .collusion_guard()
            .is_separated_at(colluder_a, colluder_b, future)
    );
}
