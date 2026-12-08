//! End-to-end live WebSocket integration tests for LibreOkey's authoritative match manager,
//! CSPRNG tile dealing, zero-information-leakage projection/redaction, disconnect grace window,
//! server-side AI takeover, seat reclaim, and Classic / 101 Okey variants.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use libreokey_101::{FoldingMode, Okey101Action, Okey101Config, TurnPhase as Okey101TurnPhase};
use libreokey_classic::{ClassicAction, ClassicConfig, TurnPhase as ClassicTurnPhase};
use libreokey_core::{PlayMode, Seat, TileId};
use libreokey_protocol::{
    AccountId, ClientEnvelope, ClientMessage, CreateTable, ErrorCode, GameActionPayload, JoinTable,
    MatchEventsBroadcast, MatchStateSync, PlayerConnectionChanged, ReconnectTable, ReconnectToken,
    RegisterAccount, RequestId, ResumeSession, SeatConnectionStatus, SeatOccupant, ServerEnvelope,
    ServerMessage, SessionToken, StartTableMatch, SubmitAction, TableId, TableJoined, TableKind,
    TableRuleConfig, TableSnapshot,
};
use libreokey_server::app::{AppState, DatabaseStatus, StaticDatabaseProbe, build_router};
use libreokey_server::auth::{
    Argon2Config, AuthService, AuthStore, InMemoryAuthStore, RateLimitConfig,
};
use libreokey_server::config::ServerConfig;
use libreokey_server::match_engine::{MatchManager, MatchManagerConfig, SeededRngProvider};
use libreokey_view::{ClassicPlayerEvent, Okey101PlayerEvent, PlayerEvent};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct MatchHarness {
    addr: SocketAddr,
    server_handle: tokio::task::JoinHandle<()>,
}

impl MatchHarness {
    async fn spawn(matches: MatchManager) -> Self {
        let mut config = ServerConfig::default();
        config.auth.pow_difficulty = 0;
        config.auth.register_rate_limit_per_hour = 200;

        let store = Arc::new(InMemoryAuthStore::new());
        let rate_limits =
            RateLimitConfig::from_register_per_hour(config.auth.register_rate_limit_per_hour);
        let auth = Arc::new(AuthService::with_options(
            store as Arc<dyn AuthStore>,
            config.auth.clone(),
            Argon2Config::fast_for_tests(),
            rate_limits,
        ));
        let state = AppState::with_services(
            Arc::new(config),
            Arc::new(StaticDatabaseProbe(DatabaseStatus::Connected)),
            auth,
            matches,
        );
        let router = build_router(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral loopback listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener must have local addr");

        let server_handle = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .expect("test server should serve cleanly");
        });

        Self {
            addr,
            server_handle,
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}/ws", self.addr)
    }
}

impl Drop for MatchHarness {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

struct RegisteredClient {
    ws: WsStream,
    account_id: AccountId,
    session_token: SessionToken,
    device_fingerprint: String,
    next_req_id: u64,
}

impl RegisteredClient {
    async fn connect_and_register(url: &str, username: &str, device_fp: &str) -> Self {
        let (mut ws, _) = connect_async(url)
            .await
            .expect("WebSocket client should connect to /ws");
        let reply = send_and_recv_reply(
            &mut ws,
            1,
            RegisterAccount {
                username: username.to_owned(),
                password: "StrongPassword!123".to_owned(),
                pow_nonce: 0,
                device_fingerprint: device_fp.to_owned(),
            },
        )
        .await;
        let reg = match reply.message {
            ServerMessage::RegisteredAccount(reg) => reg,
            other => panic!("expected RegisteredAccount for {username}, got {other:?}"),
        };
        Self {
            ws,
            account_id: reg.account_id,
            session_token: reg.session_token,
            device_fingerprint: device_fp.to_owned(),
            next_req_id: 2,
        }
    }

    async fn reconnect_fresh_socket(&mut self, url: &str) {
        let (mut ws, _) = connect_async(url)
            .await
            .expect("fresh WebSocket client should connect to /ws");
        let req_id = self.take_req_id();
        let reply = send_and_recv_reply(
            &mut ws,
            req_id,
            ResumeSession {
                session_token: self.session_token.clone(),
                device_fingerprint: self.device_fingerprint.clone(),
            },
        )
        .await;
        match reply.message {
            ServerMessage::Authenticated(auth) => {
                assert_eq!(auth.account_id, self.account_id);
            }
            other => panic!("expected Authenticated on ResumeSession, got {other:?}"),
        }
        self.ws = ws;
    }

    fn take_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id += 1;
        id
    }

    async fn send(&mut self, message: impl Into<ClientMessage>) -> u64 {
        let req_id = self.take_req_id();
        send_msg(&mut self.ws, req_id, message).await;
        req_id
    }

    async fn recv_raw(&mut self) -> (String, ServerEnvelope) {
        recv_raw_envelope(&mut self.ws, Duration::from_secs(3)).await
    }

    async fn recv_reply(&mut self, expected_req_id: u64) -> ServerEnvelope {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (_, env) = recv_raw_envelope(&mut self.ws, remaining).await;
            if env.request_id == Some(RequestId(expected_req_id)) {
                return env;
            }
        }
    }

    async fn drain_pending(&mut self) {
        while let Ok(Some(Ok(_))) =
            tokio::time::timeout(Duration::from_millis(25), self.ws.next()).await
        {}
    }
}

async fn send_msg(ws: &mut WsStream, request_id: u64, message: impl Into<ClientMessage>) {
    let env = ClientEnvelope::with_request_id(RequestId(request_id), message);
    ws.send(Message::Text(env.to_json().unwrap().into()))
        .await
        .expect("sending client frame should succeed");
}

async fn recv_raw_envelope(ws: &mut WsStream, timeout: Duration) -> (String, ServerEnvelope) {
    let frame = tokio::time::timeout(timeout, ws.next())
        .await
        .expect("timed out waiting for server WebSocket frame")
        .expect("WebSocket stream closed unexpectedly")
        .expect("WebSocket receive error");
    let text = match frame {
        Message::Text(t) => t.to_string(),
        other => panic!("expected UTF-8 JSON text frame, got {other:?}"),
    };
    let env = ServerEnvelope::from_json(&text).expect("frame must decode as ServerEnvelope");
    (text, env)
}

async fn send_and_recv_reply(
    ws: &mut WsStream,
    request_id: u64,
    message: impl Into<ClientMessage>,
) -> ServerEnvelope {
    send_msg(ws, request_id, message).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (_, env) = recv_raw_envelope(ws, remaining).await;
        if env.request_id == Some(RequestId(request_id)) {
            return env;
        }
    }
}

/// Recursively collects every `"id": <u8>` integer field from a serialized JSON payload.
///
/// Both `Tile { id, .. }` and `TileId(u8)` fields in `PlayerView` and `PlayerEvent` carry tile
/// identities; asserting opponent rack tile IDs are absent from the entire serialized JSON frame
/// proves zero information leakage on the wire.
fn collect_tile_ids_in_json(value: &serde_json::Value, out: &mut HashSet<u8>) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(id_val) = map.get("id").and_then(|v| v.as_u64())
                && let Ok(id_u8) = u8::try_from(id_val)
            {
                out.insert(id_u8);
            }
            if let Some(id_val) = map.get("tile_id").and_then(|v| v.as_u64())
                && let Ok(id_u8) = u8::try_from(id_val)
            {
                out.insert(id_u8);
            }
            for v in map.values() {
                collect_tile_ids_in_json(v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_tile_ids_in_json(item, out);
            }
        }
        _ => {}
    }
}

async fn wait_for_sync_frame(
    client: &mut RegisteredClient,
) -> (String, MatchEventsBroadcast, String, MatchStateSync) {
    let mut events_pair: Option<(String, MatchEventsBroadcast)> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (raw, env) = recv_raw_envelope(&mut client.ws, remaining).await;
        match env.message {
            ServerMessage::MatchEventsBroadcast(ev) => {
                events_pair = Some((raw, ev));
            }
            ServerMessage::MatchStateSync(sync) => {
                let (ev_raw, ev) = events_pair
                    .expect("MatchEventsBroadcast must precede MatchStateSync in fan-out");
                return (ev_raw, ev, raw, sync);
            }
            ServerMessage::TableUpdated(_) | ServerMessage::PlayerConnectionChanged(_) => {}
            other => panic!("unexpected server message while waiting for sync: {other:?}"),
        }
    }
    panic!("timed out waiting for MatchEventsBroadcast + MatchStateSync");
}

#[tokio::test]
async fn classic_four_player_csprng_zero_leakage_and_move_validation_over_ws() {
    // Production MatchManager::new uses OsCsprngProvider strictly.
    let manager = MatchManager::new(MatchManagerConfig {
        disconnect_grace: Duration::from_secs(30),
        ai_step_delay: Duration::ZERO,
        enforce_same_network_block: false,
        ..MatchManagerConfig::default()
    });
    let harness = MatchHarness::spawn(manager).await;

    let mut clients = Vec::with_capacity(4);
    for idx in 0..4 {
        clients.push(
            RegisteredClient::connect_and_register(
                &harness.ws_url(),
                &format!("ClassicP{idx}"),
                &format!("fp-classic-{idx}"),
            )
            .await,
        );
    }

    // Host creates a 4-player human Classic Solo table (fill_empty_with_ai = false).
    let mut rules = TableRuleConfig::classic(ClassicConfig::solo());
    rules.fill_empty_with_ai = false;
    let create_req = clients[0]
        .send(CreateTable {
            name: "CSPRNG Zero Leakage Classic".to_owned(),
            kind: TableKind::PublicCasual,
            password: None,
            rules,
        })
        .await;
    let host_joined: TableJoined = match clients[0].recv_reply(create_req).await.message {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined for host, got {other:?}"),
    };
    assert_eq!(host_joined.your_seat, Seat::South);
    let table_id: TableId = host_joined.table.table_id.clone();

    // Starting before all 4 seats are filled (when fill_empty_with_ai == false) must fail.
    let early_start = clients[0]
        .send(StartTableMatch {
            table_id: table_id.clone(),
        })
        .await;
    match clients[0].recv_reply(early_start).await.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::SeatNotAvailable),
        other => panic!("expected SeatNotAvailable, got {other:?}"),
    }

    // Players 1..3 join and receive distinct CSPRNG ReconnectTokens.
    let mut tokens = HashSet::new();
    tokens.insert(host_joined.reconnect_token.as_str().to_owned());
    for (idx, client) in clients.iter_mut().enumerate().skip(1) {
        let req_id = client
            .send(JoinTable {
                table_id: table_id.clone(),
                password: None,
            })
            .await;
        match client.recv_reply(req_id).await.message {
            ServerMessage::TableJoined(joined) => {
                assert_eq!(joined.your_seat, Seat::ALL[idx]);
                assert!(
                    tokens.insert(joined.reconnect_token.as_str().to_owned()),
                    "every seat must receive a unique CSPRNG reconnect token"
                );
            }
            other => panic!("expected TableJoined for seat {idx}, got {other:?}"),
        }
    }
    for client in &mut clients {
        client.drain_pending().await;
    }

    // Non-host attempting StartTableMatch must be rejected with NotTableHost.
    let non_host_start = clients[1]
        .send(StartTableMatch {
            table_id: table_id.clone(),
        })
        .await;
    match clients[1].recv_reply(non_host_start).await.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::NotTableHost),
        other => panic!("expected NotTableHost, got {other:?}"),
    }

    // Host starts the match -> CSPRNG shuffle/deal & per-seat zero-leakage fan-out.
    let _start_req = clients[0]
        .send(StartTableMatch {
            table_id: table_id.clone(),
        })
        .await;

    let mut rack_ids: Vec<HashSet<TileId>> = Vec::with_capacity(4);
    let mut sync_raws: Vec<String> = Vec::with_capacity(4);
    let mut starting_seat = None;

    for (idx, client) in clients.iter_mut().enumerate() {
        let (_ev_raw, ev, sync_raw, sync) = wait_for_sync_frame(client).await;
        assert_eq!(ev.turn_seq, 1);
        assert_eq!(sync.turn_seq, 1);
        assert!(sync.active_turn_deadline_ms.is_some());
        assert_eq!(sync.view.viewer(), Seat::ALL[idx]);
        assert_eq!(sync.view.variant_id(), "classic");
        starting_seat = Some(sync.view.starting_seat());

        let expected_tiles = if sync.view.viewer() == sync.view.starting_seat() {
            15
        } else {
            14
        };
        assert_eq!(sync.view.my_rack().tile_count(), expected_tiles);
        rack_ids.push(sync.view.my_rack().tiles().map(|t| t.id()).collect());
        sync_raws.push(sync_raw);
    }

    // All 4 dealt hands must be pairwise disjoint (57 unique tiles total).
    let mut dealt_union = HashSet::new();
    for ids in &rack_ids {
        for &id in ids {
            assert!(
                dealt_union.insert(id),
                "duplicate tile {id:?} across CSPRNG dealt racks"
            );
        }
    }
    assert_eq!(dealt_union.len(), 57);

    // Zero-leakage JSON check: no seat's wire MatchStateSync contains any opponent's tile ID
    // or any hidden stock array.
    for (viewer_idx, raw_json) in sync_raws.iter().enumerate() {
        assert!(
            !raw_json.contains("\"racks\""),
            "wire frame must never expose full racks array"
        );
        let parsed: serde_json::Value = serde_json::from_str(raw_json).unwrap();
        let mut present_ids = HashSet::new();
        collect_tile_ids_in_json(&parsed, &mut present_ids);

        for (other_idx, other_ids) in rack_ids.iter().enumerate() {
            if viewer_idx == other_idx {
                continue;
            }
            for tile_id in other_ids {
                assert!(
                    !present_ids.contains(&tile_id.0),
                    "seat {viewer_idx} MatchStateSync leaked opponent {other_idx} tile {tile_id:?}"
                );
            }
        }
    }

    let starter = starting_seat.unwrap();
    let starter_idx = starter.index();
    let next_idx = starter.next().index();

    // 1. Out-of-turn action from non-active seat -> ErrorCode::NotYourTurn.
    let oot_req = clients[next_idx]
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: 1,
            action: GameActionPayload::from(ClassicAction::DrawFromStock),
        })
        .await;
    match clients[next_idx].recv_reply(oot_req).await.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::NotYourTurn),
        other => panic!("expected NotYourTurn, got {other:?}"),
    }

    // 2. Wrong variant action (101 action on Classic table) -> ErrorCode::InvalidActionForVariant.
    let wrong_var_req = clients[starter_idx]
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: 1,
            action: GameActionPayload::from(Okey101Action::DrawFromStock),
        })
        .await;
    match clients[starter_idx].recv_reply(wrong_var_req).await.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::InvalidActionForVariant),
        other => panic!("expected InvalidActionForVariant, got {other:?}"),
    }

    // 3. Stale turn_seq -> ErrorCode::IllegalMove (stale_turn_seq).
    let discard_tile = *rack_ids[starter_idx].iter().next().unwrap();
    let stale_req = clients[starter_idx]
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: 99,
            action: GameActionPayload::from(ClassicAction::Discard(discard_tile)),
        })
        .await;
    match clients[starter_idx].recv_reply(stale_req).await.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::IllegalMove);
            assert_eq!(
                err.details.get("reason").map(String::as_str),
                Some("stale_turn_seq")
            );
        }
        other => panic!("expected IllegalMove(stale_turn_seq), got {other:?}"),
    }

    // 4. Illegal move in MustDiscard phase (DrawFromStock before discarding) -> ErrorCode::IllegalMove.
    let illegal_req = clients[starter_idx]
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: 1,
            action: GameActionPayload::from(ClassicAction::DrawFromStock),
        })
        .await;
    match clients[starter_idx].recv_reply(illegal_req).await.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::IllegalMove),
        other => panic!("expected IllegalMove, got {other:?}"),
    }

    // 5. Legal discard from starter advances turn_seq to 2 and hands turn to next_idx.
    let _discard_req = clients[starter_idx]
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: 1,
            action: GameActionPayload::from(ClassicAction::Discard(discard_tile)),
        })
        .await;
    for client in &mut clients {
        let (_ev_raw, ev, _sync_raw, sync) = wait_for_sync_frame(client).await;
        assert_eq!(ev.turn_seq, 2);
        assert_eq!(sync.turn_seq, 2);
        assert_eq!(sync.view.current_turn(), Seat::ALL[next_idx]);
    }

    // 6. Next seat draws from stock -> verify redacted stock draw JSON across all 4 sockets.
    let _draw_req = clients[next_idx]
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: 2,
            action: GameActionPayload::from(ClassicAction::DrawFromStock),
        })
        .await;

    let mut drawn_tile_id: Option<TileId> = None;
    let mut non_drawer_frames: Vec<(usize, String, String)> = Vec::new();

    for (idx, client) in clients.iter_mut().enumerate() {
        let (ev_raw, ev, sync_raw, sync) = wait_for_sync_frame(client).await;
        assert_eq!(ev.turn_seq, 3);
        assert_eq!(sync.turn_seq, 3);
        match &ev.events[0] {
            PlayerEvent::Classic(ClassicPlayerEvent::TileDrawnFromStock { seat, tile, .. }) => {
                assert_eq!(*seat, Seat::ALL[next_idx]);
                if idx == next_idx {
                    let drawn = tile.expect("drawing seat MUST observe the drawn tile");
                    assert!(
                        sync.view.my_rack().contains(drawn.id()),
                        "drawn tile must be present on drawing seat's updated rack"
                    );
                    drawn_tile_id = Some(drawn.id());
                } else {
                    assert!(
                        tile.is_none(),
                        "non-drawing seat {idx} MUST receive redacted tile: None"
                    );
                    non_drawer_frames.push((idx, ev_raw, sync_raw));
                }
            }
            other => panic!("expected Classic TileDrawnFromStock, got {other:?}"),
        }
    }

    let drawn_id = drawn_tile_id.expect("drawing seat must have observed drawn tile id");
    for (idx, ev_raw, sync_raw) in non_drawer_frames {
        let ev_val: serde_json::Value = serde_json::from_str(&ev_raw).unwrap();
        let sync_val: serde_json::Value = serde_json::from_str(&sync_raw).unwrap();
        let mut ev_ids = HashSet::new();
        let mut sync_ids = HashSet::new();
        collect_tile_ids_in_json(&ev_val, &mut ev_ids);
        collect_tile_ids_in_json(&sync_val, &mut sync_ids);
        assert!(
            !ev_ids.contains(&drawn_id.0),
            "non-drawing seat {idx} MatchEventsBroadcast leaked drawn tile {drawn_id:?}"
        );
        assert!(
            !sync_ids.contains(&drawn_id.0),
            "non-drawing seat {idx} MatchStateSync leaked drawn tile {drawn_id:?}"
        );
    }
}

#[tokio::test]
async fn disconnect_grace_ai_takeover_and_seat_reclaim_lifecycle_over_ws() {
    let manager = MatchManager::with_rng_provider(
        MatchManagerConfig {
            disconnect_grace: Duration::from_millis(120),
            turn_timeout_override: None,
            ai_step_delay: Duration::from_millis(15),
            enforce_same_network_block: false,
            ..MatchManagerConfig::default()
        },
        Arc::new(SeededRngProvider::new(2026)),
    );
    let harness = MatchHarness::spawn(manager).await;

    let mut alice =
        RegisteredClient::connect_and_register(&harness.ws_url(), "AliceHost", "fp-alice").await;
    let mut bob =
        RegisteredClient::connect_and_register(&harness.ws_url(), "BobGuest", "fp-bob").await;

    // Alice creates a Classic Solo table with fill_empty_with_ai = true (North & West will be AI).
    let mut rules = TableRuleConfig::classic(ClassicConfig::solo());
    rules.fill_empty_with_ai = true;
    let create_req = alice
        .send(CreateTable {
            name: "Disconnect & Takeover Arena".to_owned(),
            kind: TableKind::PublicCasual,
            password: None,
            rules,
        })
        .await;
    let alice_joined = match alice.recv_reply(create_req).await.message {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined for Alice, got {other:?}"),
    };
    assert_eq!(alice_joined.your_seat, Seat::South);
    let table_id = alice_joined.table.table_id.clone();

    // Bob joins at Seat::East and stores his CSPRNG ReconnectToken.
    let join_req = bob
        .send(JoinTable {
            table_id: table_id.clone(),
            password: None,
        })
        .await;
    let bob_joined = match bob.recv_reply(join_req).await.message {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined for Bob, got {other:?}"),
    };
    assert_eq!(bob_joined.your_seat, Seat::East);
    let bob_reconnect_token = bob_joined.reconnect_token.clone();
    alice.drain_pending().await;

    // Start the match -> North & West become AI bots.
    let _start_req = alice
        .send(StartTableMatch {
            table_id: table_id.clone(),
        })
        .await;

    // Advance until either Alice (South) or Bob (East) holds the active turn (AI bots North/West
    // automatically play through if the seeded deal started at North or West).
    let mut latest_alice_sync: Option<MatchStateSync> = None;
    let mut latest_bob_sync: Option<MatchStateSync> = None;

    let wait_human_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < wait_human_deadline {
        let (_, _, _, sync_a) = wait_for_sync_frame(&mut alice).await;
        let (_, _, _, sync_b) = wait_for_sync_frame(&mut bob).await;
        assert_eq!(sync_a.turn_seq, sync_b.turn_seq);
        let cur = sync_a.view.current_turn();
        latest_alice_sync = Some(sync_a);
        latest_bob_sync = Some(sync_b);
        if cur == Seat::South || cur == Seat::East {
            break;
        }
    }
    let sync_a = latest_alice_sync.expect("Alice must have received MatchStateSync");
    let sync_b = latest_bob_sync.expect("Bob must have received MatchStateSync");
    assert!(
        sync_a.view.current_turn() == Seat::South || sync_a.view.current_turn() == Seat::East,
        "turn should have reached a human seat, got {:?}",
        sync_a.view.current_turn()
    );

    // Ensure it is Bob's (East) turn before testing disconnect -> AI takeover.
    let mut current_alice_sync = sync_a;
    let mut current_bob_sync = sync_b;
    if current_alice_sync.view.current_turn() == Seat::South {
        // Complete Alice's turn so control reaches Bob (East).
        let phase = current_alice_sync.view.as_classic().unwrap().turn_phase;
        if phase == ClassicTurnPhase::MustDraw {
            let _ = alice
                .send(SubmitAction {
                    table_id: table_id.clone(),
                    turn_seq: current_alice_sync.turn_seq,
                    action: GameActionPayload::from(ClassicAction::DrawFromStock),
                })
                .await;
            let (_, _, _, sa) = wait_for_sync_frame(&mut alice).await;
            let (_, _, _, _) = wait_for_sync_frame(&mut bob).await;
            current_alice_sync = sa;
        }
        let discard_id = current_alice_sync
            .view
            .my_rack()
            .tiles()
            .next()
            .unwrap()
            .id();
        let _ = alice
            .send(SubmitAction {
                table_id: table_id.clone(),
                turn_seq: current_alice_sync.turn_seq,
                action: GameActionPayload::from(ClassicAction::Discard(discard_id)),
            })
            .await;
        let (_, _, _, sa) = wait_for_sync_frame(&mut alice).await;
        let (_, _, _, sb) = wait_for_sync_frame(&mut bob).await;
        current_alice_sync = sa;
        current_bob_sync = sb;
    }
    assert_eq!(current_alice_sync.view.current_turn(), Seat::East);
    assert_eq!(current_bob_sync.view.current_turn(), Seat::East);

    // --- PART A: Disconnect -> Grace Window -> Invalid Token Rejection -> Reconnect Before Grace Expiry ---
    let _ = bob.ws.close(None).await;

    // Alice observes DisconnectedGrace for Seat::East.
    let mut saw_grace = false;
    let mut saw_disconnected_snapshot = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !(saw_grace && saw_disconnected_snapshot) {
        let (_, env) = alice.recv_raw().await;
        match env.message {
            ServerMessage::PlayerConnectionChanged(PlayerConnectionChanged {
                table_id: tid,
                seat,
                status,
            }) => {
                assert_eq!(tid, table_id);
                assert_eq!(seat, Seat::East);
                assert!(matches!(
                    status,
                    SeatConnectionStatus::DisconnectedGrace { .. }
                ));
                saw_grace = true;
            }
            ServerMessage::TableUpdated(upd) => {
                if matches!(
                    &upd.table.seats[Seat::East.index()].occupant,
                    SeatOccupant::Human {
                        connected: false,
                        ..
                    }
                ) {
                    saw_disconnected_snapshot = true;
                }
            }
            other => panic!("unexpected frame on Bob disconnect: {other:?}"),
        }
    }
    assert!(saw_grace && saw_disconnected_snapshot);

    // Bob opens a fresh WebSocket and resumes his auth session BEFORE grace expires.
    bob.reconnect_fresh_socket(&harness.ws_url()).await;

    // Invalid reconnect token MUST be rejected with ErrorCode::ReconnectTokenInvalid.
    let bad_token = ReconnectToken::new("0".repeat(64)).unwrap();
    let bad_rec_req = bob
        .send(ReconnectTable {
            table_id: table_id.clone(),
            reconnect_token: bad_token,
        })
        .await;
    match bob.recv_reply(bad_rec_req).await.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::ReconnectTokenInvalid),
        other => panic!("expected ReconnectTokenInvalid, got {other:?}"),
    }

    // Valid reconnect token reclaims seat during grace window and cancels the grace timer!
    let good_rec_req = bob
        .send(ReconnectTable {
            table_id: table_id.clone(),
            reconnect_token: bob_reconnect_token.clone(),
        })
        .await;
    match bob.recv_reply(good_rec_req).await.message {
        ServerMessage::Reconnected(rec) => {
            assert_eq!(rec.your_seat, Seat::East);
            assert_eq!(rec.view.viewer(), Seat::East);
            assert_eq!(rec.turn_seq, current_bob_sync.turn_seq);
        }
        other => panic!("expected Reconnected during grace, got {other:?}"),
    }

    // Alice observes Reclaimed + TableUpdated(connected: true).
    let mut saw_reclaimed = false;
    let mut saw_reconnected_snapshot = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !(saw_reclaimed && saw_reconnected_snapshot) {
        let (_, env) = alice.recv_raw().await;
        match env.message {
            ServerMessage::PlayerConnectionChanged(chg) => {
                assert_eq!(chg.seat, Seat::East);
                assert_eq!(chg.status, SeatConnectionStatus::Reclaimed);
                saw_reclaimed = true;
            }
            ServerMessage::TableUpdated(upd) => {
                if matches!(
                    &upd.table.seats[Seat::East.index()].occupant,
                    SeatOccupant::Human {
                        connected: true,
                        ..
                    }
                ) {
                    saw_reconnected_snapshot = true;
                }
            }
            other => panic!("unexpected frame on grace reclaim: {other:?}"),
        }
    }
    assert!(saw_reclaimed && saw_reconnected_snapshot);

    // Wait past the original 120ms grace duration and confirm NO AiTakeover fires!
    let no_takeover = tokio::time::timeout(Duration::from_millis(200), alice.ws.next()).await;
    assert!(
        no_takeover.is_err(),
        "grace timer must have been cancelled on reconnect; unexpected frame: {no_takeover:?}"
    );

    // --- PART B: Full Disconnect -> Grace Expiry -> AI Takeover -> AI Plays Turns -> Reclaim ---
    let turn_seq_before_takeover = current_alice_sync.turn_seq;
    let _ = bob.ws.close(None).await;

    // Alice should observe: DisconnectedGrace -> AiTakeover -> TableUpdated(AiBot replacing Bob)
    // -> AI plays East, North, West turns until control returns to Alice (South)!
    let mut saw_grace_2 = false;
    let mut saw_ai_takeover = false;
    let mut saw_ai_occupant_snapshot = false;
    let mut sync_back_at_alice: Option<MatchStateSync> = None;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (_, env) = recv_raw_envelope(&mut alice.ws, remaining).await;
        match env.message {
            ServerMessage::PlayerConnectionChanged(chg) => {
                assert_eq!(chg.seat, Seat::East);
                match chg.status {
                    SeatConnectionStatus::DisconnectedGrace { .. } => saw_grace_2 = true,
                    SeatConnectionStatus::AiTakeover { ai_difficulty } => {
                        assert!(!ai_difficulty.is_empty());
                        saw_ai_takeover = true;
                    }
                    other => panic!("unexpected status during AI takeover flow: {other:?}"),
                }
            }
            ServerMessage::TableUpdated(upd) => {
                if let SeatOccupant::AiBot {
                    replacing_account_id: Some(ref acc),
                    ..
                } = upd.table.seats[Seat::East.index()].occupant
                {
                    assert_eq!(acc, &bob.account_id);
                    saw_ai_occupant_snapshot = true;
                }
            }
            ServerMessage::MatchEventsBroadcast(_) => {}
            ServerMessage::MatchStateSync(sync) => {
                if sync.turn_seq > turn_seq_before_takeover
                    && sync.view.current_turn() == Seat::South
                    && !sync.view.is_finished()
                {
                    sync_back_at_alice = Some(sync);
                    break;
                }
            }
            other => panic!("unexpected message during AI takeover: {other:?}"),
        }
    }

    assert!(saw_grace_2, "must observe DisconnectedGrace");
    assert!(
        saw_ai_takeover,
        "must observe AiTakeover after grace expiry"
    );
    assert!(
        saw_ai_occupant_snapshot,
        "TableUpdated must expose AiBot replacing Bob's account_id"
    );
    let alice_after_ai = sync_back_at_alice
        .expect("server AI takeover + North/West bots must advance turns back to Alice");
    assert!(
        alice_after_ai.turn_seq >= turn_seq_before_takeover + 6,
        "expected East (takeover AI) + North (AI) + West (AI) to execute at least 6 draw/discard actions"
    );

    // Bob opens a third socket and tries SubmitAction BEFORE ReconnectTable -> SeatReplacedByAi!
    bob.reconnect_fresh_socket(&harness.ws_url()).await;
    let premature_req = bob
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: alice_after_ai.turn_seq,
            action: GameActionPayload::from(ClassicAction::DrawFromStock),
        })
        .await;
    match bob.recv_reply(premature_req).await.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::SeatReplacedByAi),
        other => panic!("expected SeatReplacedByAi before ReconnectTable, got {other:?}"),
    }

    // Bob reclaims his seat from AiTakeover via ReconnectTable!
    let reclaim_req = bob
        .send(ReconnectTable {
            table_id: table_id.clone(),
            reconnect_token: bob_reconnect_token,
        })
        .await;
    let bob_reclaimed = match bob.recv_reply(reclaim_req).await.message {
        ServerMessage::Reconnected(rec) => *rec,
        other => panic!("expected Reconnected from AiTakeover, got {other:?}"),
    };
    assert_eq!(bob_reclaimed.your_seat, Seat::East);
    assert_eq!(bob_reclaimed.view.viewer(), Seat::East);
    assert_eq!(bob_reclaimed.turn_seq, alice_after_ai.turn_seq);
    assert_eq!(
        bob_reclaimed.table.seats[Seat::East.index()].occupant,
        SeatOccupant::Human {
            account_id: bob.account_id.clone(),
            username: "BobGuest".to_owned(),
            connected: true,
            rarest_badge: None,
        }
    );

    // Alice receives PlayerConnectionChanged(Reclaimed) + TableUpdated(Human connected: true).
    let mut saw_final_reclaimed = false;
    let mut saw_final_human_snapshot = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline
        && !(saw_final_reclaimed && saw_final_human_snapshot)
    {
        let (_, env) = alice.recv_raw().await;
        match env.message {
            ServerMessage::PlayerConnectionChanged(chg) => {
                assert_eq!(chg.seat, Seat::East);
                assert_eq!(chg.status, SeatConnectionStatus::Reclaimed);
                saw_final_reclaimed = true;
            }
            ServerMessage::TableUpdated(upd) => {
                if matches!(
                    &upd.table.seats[Seat::East.index()].occupant,
                    SeatOccupant::Human {
                        connected: true,
                        ..
                    }
                ) {
                    saw_final_human_snapshot = true;
                }
            }
            other => panic!("unexpected frame after Bob reclaimed seat: {other:?}"),
        }
    }
    assert!(saw_final_reclaimed && saw_final_human_snapshot);

    // Alice finishes her turn -> passes turn back to reclaimed Bob (East).
    let _ = alice
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: alice_after_ai.turn_seq,
            action: GameActionPayload::from(ClassicAction::DrawFromStock),
        })
        .await;
    let (_, _, _, alice_after_draw) = wait_for_sync_frame(&mut alice).await;
    let (_, _, _, _bob_after_draw) = wait_for_sync_frame(&mut bob).await;

    let alice_discard = alice_after_draw.view.my_rack().tiles().next().unwrap().id();
    let _ = alice
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: alice_after_draw.turn_seq,
            action: GameActionPayload::from(ClassicAction::Discard(alice_discard)),
        })
        .await;
    let (_, _, _, _alice_sync) = wait_for_sync_frame(&mut alice).await;
    let (_, _, _, bob_turn_sync) = wait_for_sync_frame(&mut bob).await;
    assert_eq!(bob_turn_sync.view.current_turn(), Seat::East);

    // Reclaimed Bob immediately submits legal DrawFromStock + Discard on his new socket!
    let _ = bob
        .send(SubmitAction {
            table_id: table_id.clone(),
            turn_seq: bob_turn_sync.turn_seq,
            action: GameActionPayload::from(ClassicAction::DrawFromStock),
        })
        .await;
    let (_, _, _, _) = wait_for_sync_frame(&mut alice).await;
    let (_, _, _, bob_after_draw) = wait_for_sync_frame(&mut bob).await;
    assert_eq!(bob_after_draw.view.current_turn(), Seat::East);

    let bob_discard = bob_after_draw.view.my_rack().tiles().next().unwrap().id();
    let _ = bob
        .send(SubmitAction {
            table_id,
            turn_seq: bob_after_draw.turn_seq,
            action: GameActionPayload::from(ClassicAction::Discard(bob_discard)),
        })
        .await;
    let (_, _, _, alice_final) = wait_for_sync_frame(&mut alice).await;
    let (_, _, _, bob_final) = wait_for_sync_frame(&mut bob).await;
    assert_eq!(alice_final.turn_seq, bob_after_draw.turn_seq + 1);
    assert_eq!(bob_final.turn_seq, bob_after_draw.turn_seq + 1);
}

#[tokio::test]
async fn classic_paired_and_okey101_modes_with_zero_leakage_ai_and_timeout_over_ws() {
    // --- Mode 1: Classic Okey 2v2 Ortili (Partnership) with 1 Human + 3 AI Bots ---
    {
        let manager = MatchManager::with_rng_provider(
            MatchManagerConfig {
                ai_step_delay: Duration::from_millis(5),
                enforce_same_network_block: false,
                ..MatchManagerConfig::default()
            },
            Arc::new(SeededRngProvider::new(11)),
        );
        let harness = MatchHarness::spawn(manager).await;
        let mut host =
            RegisteredClient::connect_and_register(&harness.ws_url(), "OrtiliHost", "fp-o1").await;

        let create_req = host
            .send(CreateTable {
                name: "Classic 2v2 Ortili".to_owned(),
                kind: TableKind::PublicCasual,
                password: None,
                rules: TableRuleConfig::classic(ClassicConfig::partnership()),
            })
            .await;
        let joined = match host.recv_reply(create_req).await.message {
            ServerMessage::TableJoined(j) => *j,
            other => panic!("expected TableJoined, got {other:?}"),
        };
        assert_eq!(joined.table.rules.play_mode, PlayMode::Partnership);
        let table_id = joined.table.table_id;

        let _ = host
            .send(StartTableMatch {
                table_id: table_id.clone(),
            })
            .await;

        // Wait until turn reaches South (host) after any AI seats complete their turns.
        let mut sync = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let (_, _, _, s) = wait_for_sync_frame(&mut host).await;
            let classic = s.view.as_classic().expect("must be Classic player view");
            assert_eq!(classic.config.play_mode, PlayMode::Partnership);
            if s.view.current_turn() == Seat::South || s.view.is_finished() {
                sync = Some(s);
                break;
            }
        }
        let s = sync.expect("Classic 2v2 Partnership table should deliver active turn to host");
        assert!(matches!(s.view.my_rack().tile_count(), 14 | 15));
    }

    // --- Mode 2: 101 Okey Katlamasız (NonFolding) Solo with 2 Humans + 2 AI Bots ---
    // Verifies 22/21 initial deal, zero-leakage Okey101PlayerView JSON, and redacted stock draw.
    {
        let manager = MatchManager::with_rng_provider(
            MatchManagerConfig {
                ai_step_delay: Duration::from_millis(5),
                enforce_same_network_block: false,
                ..MatchManagerConfig::default()
            },
            Arc::new(SeededRngProvider::new(101)),
        );
        let harness = MatchHarness::spawn(manager).await;
        let mut p0 =
            RegisteredClient::connect_and_register(&harness.ws_url(), "Okey101P0", "fp-101-0")
                .await;
        let mut p1 =
            RegisteredClient::connect_and_register(&harness.ws_url(), "Okey101P1", "fp-101-1")
                .await;

        let create_req = p0
            .send(CreateTable {
                name: "101 Katlamasiz Solo".to_owned(),
                kind: TableKind::PublicCasual,
                password: None,
                rules: TableRuleConfig::okey101(Okey101Config::solo(FoldingMode::NonFolding)),
            })
            .await;
        let joined = match p0.recv_reply(create_req).await.message {
            ServerMessage::TableJoined(j) => *j,
            other => panic!("expected TableJoined, got {other:?}"),
        };
        let table_id = joined.table.table_id;

        let join_req = p1
            .send(JoinTable {
                table_id: table_id.clone(),
                password: None,
            })
            .await;
        assert!(matches!(
            p1.recv_reply(join_req).await.message,
            ServerMessage::TableJoined(_)
        ));
        p0.drain_pending().await;

        let _ = p0
            .send(StartTableMatch {
                table_id: table_id.clone(),
            })
            .await;

        // First sync frame is turn_seq == 1 for both human seats.
        let (_, _, raw0, sync0) = wait_for_sync_frame(&mut p0).await;
        let (_, _, raw1, sync1) = wait_for_sync_frame(&mut p1).await;
        assert_eq!(sync0.turn_seq, 1);
        assert_eq!(sync1.turn_seq, 1);

        let v0 = sync0.view.as_okey101().expect("must be Okey101PlayerView");
        let v1 = sync1.view.as_okey101().expect("must be Okey101PlayerView");
        assert_eq!(v0.config.folding, FoldingMode::NonFolding);
        assert_eq!(v0.config.play_mode, PlayMode::Solo);
        assert_eq!(
            v0.my_rack.tile_count(),
            if v0.starting_seat == Seat::South {
                22
            } else {
                21
            }
        );
        assert_eq!(
            v1.my_rack.tile_count(),
            if v1.starting_seat == Seat::East {
                22
            } else {
                21
            }
        );

        // Zero-leakage check between P0 and P1 on 101 Okey wire JSON.
        let p0_tiles: HashSet<TileId> = v0.my_rack.tiles().map(|t| t.id()).collect();
        let p1_tiles: HashSet<TileId> = v1.my_rack.tiles().map(|t| t.id()).collect();
        assert!(p0_tiles.is_disjoint(&p1_tiles));

        let mut p0_json_ids = HashSet::new();
        let mut p1_json_ids = HashSet::new();
        collect_tile_ids_in_json(&serde_json::from_str(&raw0).unwrap(), &mut p0_json_ids);
        collect_tile_ids_in_json(&serde_json::from_str(&raw1).unwrap(), &mut p1_json_ids);
        for tid in &p1_tiles {
            assert!(
                !p0_json_ids.contains(&tid.0),
                "101 Okey P0 sync leaked P1 tile {tid:?}"
            );
        }
        for tid in &p0_tiles {
            assert!(
                !p1_json_ids.contains(&tid.0),
                "101 Okey P1 sync leaked P0 tile {tid:?}"
            );
        }

        // Wait until a human seat is in MustDraw phase (or advance first MustDiscard if needed)
        // and verify redacted 101 stock draw over live WS!
        let mut cur0 = sync0;
        let mut cur1 = sync1;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let turn = cur0.view.current_turn();
            let phase = cur0.view.as_okey101().unwrap().turn_phase;
            if (turn == Seat::South || turn == Seat::East) && phase == Okey101TurnPhase::MustDraw {
                break;
            }
            if turn == Seat::South && phase == Okey101TurnPhase::MustDiscard {
                let tile_id = cur0.view.my_rack().tiles().next().unwrap().id();
                let _ = p0
                    .send(SubmitAction {
                        table_id: table_id.clone(),
                        turn_seq: cur0.turn_seq,
                        action: GameActionPayload::from(Okey101Action::Discard(tile_id)),
                    })
                    .await;
            } else if turn == Seat::East && phase == Okey101TurnPhase::MustDiscard {
                let tile_id = cur1.view.my_rack().tiles().next().unwrap().id();
                let _ = p1
                    .send(SubmitAction {
                        table_id: table_id.clone(),
                        turn_seq: cur1.turn_seq,
                        action: GameActionPayload::from(Okey101Action::Discard(tile_id)),
                    })
                    .await;
            }
            let (_, _, _, s0) = wait_for_sync_frame(&mut p0).await;
            let (_, _, _, s1) = wait_for_sync_frame(&mut p1).await;
            cur0 = s0;
            cur1 = s1;
        }

        let active_seat = cur0.view.current_turn();
        assert!(active_seat == Seat::South || active_seat == Seat::East);
        let draw_action = SubmitAction {
            table_id: table_id.clone(),
            turn_seq: cur0.turn_seq,
            action: GameActionPayload::from(Okey101Action::DrawFromStock),
        };
        if active_seat == Seat::South {
            let _ = p0.send(draw_action).await;
        } else {
            let _ = p1.send(draw_action).await;
        }

        let (_, ev0, _, _) = wait_for_sync_frame(&mut p0).await;
        let (_, ev1, _, _) = wait_for_sync_frame(&mut p1).await;
        let check_draw_ev = |ev: &MatchEventsBroadcast, viewer: Seat| match &ev.events[0] {
            PlayerEvent::Okey101(Okey101PlayerEvent::TileDrawnFromStock {
                seat, tile_id, ..
            }) => {
                assert_eq!(*seat, active_seat);
                if viewer == active_seat {
                    assert!(tile_id.is_some(), "101 drawer must see drawn tile_id");
                } else {
                    assert!(
                        tile_id.is_none(),
                        "101 non-drawer must receive redacted tile_id: None"
                    );
                }
            }
            other => panic!("expected Okey101 TileDrawnFromStock, got {other:?}"),
        };
        check_draw_ev(&ev0, Seat::South);
        check_draw_ev(&ev1, Seat::East);
    }

    // --- Mode 3: 101 Okey Katlamalı (Folding) 2v2 Ortili + Turn-Timeout AI Fallback ---
    {
        let manager = MatchManager::with_rng_provider(
            MatchManagerConfig {
                turn_timeout_override: Some(Duration::from_millis(75)),
                ai_step_delay: Duration::from_millis(5),
                enforce_same_network_block: false,
                ..MatchManagerConfig::default()
            },
            Arc::new(SeededRngProvider::new(404)),
        );
        let harness = MatchHarness::spawn(manager).await;
        let mut host =
            RegisteredClient::connect_and_register(&harness.ws_url(), "KatlamaliHost", "fp-k1")
                .await;

        let create_req = host
            .send(CreateTable {
                name: "101 Katlamali 2v2 Timeout".to_owned(),
                kind: TableKind::PublicCasual,
                password: None,
                rules: TableRuleConfig::okey101(Okey101Config::partnership(FoldingMode::Folding)),
            })
            .await;
        let table_id = match host.recv_reply(create_req).await.message {
            ServerMessage::TableJoined(j) => {
                let snap: TableSnapshot = j.table;
                assert_eq!(snap.rules.play_mode, PlayMode::Partnership);
                assert_eq!(
                    snap.rules.okey101_config.as_ref().map(|c| c.folding),
                    Some(FoldingMode::Folding)
                );
                snap.table_id
            }
            other => panic!("expected TableJoined, got {other:?}"),
        };

        let _ = host
            .send(StartTableMatch {
                table_id: table_id.clone(),
            })
            .await;

        // Host never sends any SubmitAction: turn-timeout AI fallback + 3 AI bots must keep
        // progressing the 101 Katlamalı 2v2 match without ever stalling!
        let mut max_turn_seq = 0_u64;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && max_turn_seq < 8 {
            let (_, _, _, sync) = wait_for_sync_frame(&mut host).await;
            let view101 = sync
                .view
                .as_okey101()
                .expect("must receive Okey101PlayerView");
            assert_eq!(view101.config.folding, FoldingMode::Folding);
            assert_eq!(view101.config.play_mode, PlayMode::Partnership);
            max_turn_seq = max_turn_seq.max(sync.turn_seq);
        }

        assert!(
            max_turn_seq >= 8,
            "expected turn-timeout fallback + AI bots to advance 101 Katlamalı 2v2 match to turn_seq >= 8, got {max_turn_seq}"
        );
    }
}
