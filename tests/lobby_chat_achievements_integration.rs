//! End-to-end live WebSocket integration tests for:
//! 1. Public table browser (`ListTables`) filtering & private `FriendTable` exclusion
//! 2. Short room-code (`OKY-XXXX`) friend tables, hashed table passwords, rule customization,
//!    `JoinByRoomCode` / `JoinTable` enforcement, and AI seat filling
//! 3. Quick Chat (`Kalıp Sohbet`) server-enforced cooldown, per-seat mute filtering, and
//!    mute-state persistence across reconnects
//! 4. Server-verified online achievement unlocks on match completion, active-player rarest badge
//!    calculation (excluding dormant accounts and local-only singleplayer achievements), and
//!    badge surfacing in `Authenticated` (`LoginAccount`/`ResumeSession`) and `TableSnapshot`
//!    (`TableJoined`/`TableUpdated`/`Reconnected`)

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use libreokey_101::{FoldingMode, Okey101Config};
use libreokey_achievements::{AchievementId, AchievementScope, select_rarest_online_badge};
use libreokey_ai::{AiDifficulty, SuggestedAction, choose_action};
use libreokey_classic::ClassicConfig;
use libreokey_core::{PlayMode, Seat, SeededRng, VariantId};
use libreokey_protocol::{
    AccountId, AchievementsUnlocked, ClientEnvelope, ClientMessage, CreateTable, ErrorCode,
    GameActionPayload, JoinByRoomCode, JoinTable, ListTables, LoginAccount, QuickChatPhrase,
    ROOM_CODE_ALPHABET, ReconnectTable, RegisterAccount, RequestId, ResumeSession, RoomCode,
    SeatOccupant, SendQuickChat, ServerEnvelope, ServerMessage, SessionToken, SetSeatMute,
    StartTableMatch, SubmitAction, TableBrowserFilter, TableKind, TableRuleConfig, TableSnapshot,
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
use libreokey_view::PlayerView;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const TEST_PASSWORD: &str = "StrongPassword!123";

struct TestHarness {
    addr: SocketAddr,
    achievements: Arc<AchievementService>,
    achievement_store: Arc<InMemoryAchievementStore>,
    server_handle: tokio::task::JoinHandle<()>,
}

impl TestHarness {
    async fn spawn(mut match_config: MatchManagerConfig, seed: Option<u64>) -> Self {
        match_config.enforce_same_network_block = false;
        let mut config = ServerConfig::default();
        config.matchmaking.enforce_same_network_ranked_block = false;
        config.auth.pow_difficulty = 0;
        config.auth.register_rate_limit_per_hour = 200;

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

        let matches = match seed {
            Some(s) => MatchManager::with_rng_and_achievements(
                match_config,
                Arc::new(SeededRngProvider::new(s)),
                Arc::clone(&achievements),
            ),
            None => MatchManager::with_achievements(match_config, Arc::clone(&achievements)),
        };

        let state = AppState::with_all_services(
            Arc::new(config),
            Arc::new(StaticDatabaseProbe(DatabaseStatus::Connected)),
            auth,
            Arc::clone(&achievements),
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
            achievements,
            achievement_store,
            server_handle,
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}/ws", self.addr)
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

struct WsClient {
    ws: WsStream,
    account_id: AccountId,
    username: String,
    session_token: SessionToken,
    device_fingerprint: String,
    next_req_id: u64,
}

impl WsClient {
    async fn connect_and_register(url: &str, username: &str, device_fp: &str) -> Self {
        let (mut ws, _) = connect_async(url)
            .await
            .expect("WebSocket client should connect to /ws");
        let reply = send_and_recv_reply(
            &mut ws,
            1,
            RegisterAccount {
                username: username.to_owned(),
                password: TEST_PASSWORD.to_owned(),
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
            username: reg.username,
            session_token: reg.session_token,
            device_fingerprint: device_fp.to_owned(),
            next_req_id: 2,
        }
    }

    fn account_uuid(&self) -> Uuid {
        Uuid::parse_str(self.account_id.as_str()).expect("registered account_id must be valid UUID")
    }

    fn take_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id += 1;
        id
    }

    async fn request(&mut self, message: impl Into<ClientMessage>) -> ServerEnvelope {
        let req_id = self.take_req_id();
        send_and_recv_reply(&mut self.ws, req_id, message).await
    }

    async fn send(&mut self, message: impl Into<ClientMessage>) -> u64 {
        let req_id = self.take_req_id();
        send_msg(&mut self.ws, req_id, message).await;
        req_id
    }

    async fn recv(&mut self, timeout: Duration) -> (String, ServerEnvelope) {
        recv_raw_envelope(&mut self.ws, timeout).await
    }

    async fn try_recv(&mut self, timeout: Duration) -> Option<ServerEnvelope> {
        let frame = tokio::time::timeout(timeout, self.ws.next()).await.ok()??;
        let text = match frame.expect("WebSocket receive error") {
            Message::Text(t) => t.to_string(),
            other => panic!("expected text frame, got {other:?}"),
        };
        Some(ServerEnvelope::from_json(&text).expect("valid ServerEnvelope"))
    }

    async fn drain_pending(&mut self) {
        while let Ok(Some(Ok(_))) =
            tokio::time::timeout(Duration::from_millis(25), self.ws.next()).await
        {}
    }

    async fn open_fresh_socket_and_resume(
        &mut self,
        url: &str,
    ) -> libreokey_protocol::Authenticated {
        let (mut ws, _) = connect_async(url)
            .await
            .expect("fresh WebSocket should connect");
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
        let auth = match reply.message {
            ServerMessage::Authenticated(auth) => auth,
            other => panic!("expected Authenticated on ResumeSession, got {other:?}"),
        };
        self.session_token = auth.session_token.clone();
        self.ws = ws;
        auth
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

fn fast_match_config() -> MatchManagerConfig {
    MatchManagerConfig {
        disconnect_grace: Duration::from_millis(80),
        turn_timeout_override: None,
        ai_step_delay: Duration::ZERO,
        quick_chat_cooldown: Duration::from_millis(120),
        ..MatchManagerConfig::default()
    }
}

#[tokio::test]
async fn public_table_browser_filters_and_excludes_private_friend_tables_over_ws() {
    let harness = TestHarness::spawn(fast_match_config(), Some(10)).await;
    let url = harness.ws_url();

    // 1. Open PublicCasual Classic Solo table
    let mut host_classic = WsClient::connect_and_register(&url, "HostIstanbul", "fp-br-1").await;
    let joined_classic = match host_classic
        .request(CreateTable {
            name: "Istanbul Klasik".to_owned(),
            kind: TableKind::PublicCasual,
            password: None,
            rules: TableRuleConfig::classic(ClassicConfig::solo()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    assert!(joined_classic.table.room_code.is_none());

    // 2. Password-protected PublicCasual Classic Partnership table
    let mut host_partner = WsClient::connect_and_register(&url, "HostAnkara", "fp-br-2").await;
    let joined_partner = match host_partner
        .request(CreateTable {
            name: "Ankara Ortili".to_owned(),
            kind: TableKind::PublicCasual,
            password: Some("GizliSifre99!".to_owned()),
            rules: TableRuleConfig::classic(ClassicConfig::partnership()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    assert!(joined_partner.table.has_password);
    assert!(
        !serde_json::to_string(&joined_partner)
            .unwrap()
            .contains("GizliSifre99!"),
        "table password plaintext must never appear on wire"
    );

    // 3. Full PublicCasual 101 Okey Solo table (4 human seats occupied)
    let mut host_101 = WsClient::connect_and_register(&url, "HostIzmir", "fp-br-3").await;
    let table_101_id = match host_101
        .request(CreateTable {
            name: "Izmir 101 Dolu".to_owned(),
            kind: TableKind::PublicCasual,
            password: None,
            rules: TableRuleConfig::okey101(Okey101Config::solo(FoldingMode::NonFolding)),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => j.table.table_id,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    let mut fillers = Vec::new();
    for i in 0..3 {
        let mut guest = WsClient::connect_and_register(
            &url,
            &format!("IzmirGuest{i}"),
            &format!("fp-br-fill-{i}"),
        )
        .await;
        let reply = guest
            .request(JoinTable {
                table_id: table_101_id.clone(),
                password: None,
            })
            .await;
        assert!(matches!(reply.message, ServerMessage::TableJoined(_)));
        fillers.push(guest);
    }

    // 4. In-progress PublicCasual Classic table (1 human + 3 AI)
    let mut host_active = WsClient::connect_and_register(&url, "HostBursa", "fp-br-4").await;
    let active_table_id = match host_active
        .request(CreateTable {
            name: "Bursa Aktif".to_owned(),
            kind: TableKind::PublicCasual,
            password: None,
            rules: TableRuleConfig::classic(ClassicConfig::solo()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => j.table.table_id,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    let started = host_active
        .request(StartTableMatch {
            table_id: active_table_id.clone(),
        })
        .await;
    assert!(matches!(started.message, ServerMessage::TableUpdated(_)));

    // 5. Private FriendTable (OKY-XXXX) — MUST NEVER appear in public table browser!
    let mut host_friend = WsClient::connect_and_register(&url, "HostFriend", "fp-br-5").await;
    let joined_friend = match host_friend
        .request(CreateTable {
            name: "Gizli Arkadas Masasi".to_owned(),
            kind: TableKind::FriendTable,
            password: Some("FriendPass!".to_owned()),
            rules: TableRuleConfig::classic(ClassicConfig::solo()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    assert!(joined_friend.table.room_code.is_some());

    // Browser client queries ListTables with various filters
    let mut browser = WsClient::connect_and_register(&url, "LobbyBrowser", "fp-br-view").await;

    // Default filter: all 4 PublicCasual tables visible, private FriendTable excluded
    let default_list = match browser.request(ListTables::default()).await.message {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    let names: Vec<&str> = default_list
        .tables
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(names.len(), 4);
    assert!(names.contains(&"Istanbul Klasik"));
    assert!(names.contains(&"Ankara Ortili"));
    assert!(names.contains(&"Izmir 101 Dolu"));
    assert!(names.contains(&"Bursa Aktif"));
    assert!(
        !names.contains(&"Gizli Arkadas Masasi"),
        "private FriendTable must be excluded from public table browser"
    );

    // Explicitly requesting kind = FriendTable must STILL hide private friend tables
    let friend_query = match browser
        .request(ListTables {
            filter: TableBrowserFilter {
                kind: Some(TableKind::FriendTable),
                ..TableBrowserFilter::default()
            },
        })
        .await
        .message
    {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    assert!(
        friend_query.tables.is_empty(),
        "private FriendTables must never be listed even when explicitly filtered"
    );

    // Filter by variant_id = okey101
    let only_101 = match browser
        .request(ListTables {
            filter: TableBrowserFilter {
                variant_id: Some(VariantId::new(VariantId::OKEY_101).unwrap()),
                ..TableBrowserFilter::default()
            },
        })
        .await
        .message
    {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    assert_eq!(only_101.tables.len(), 1);
    assert_eq!(only_101.tables[0].name, "Izmir 101 Dolu");
    assert_eq!(only_101.tables[0].human_count, 4);

    // Filter by play_mode = Partnership
    let only_partnership = match browser
        .request(ListTables {
            filter: TableBrowserFilter {
                play_mode: Some(PlayMode::Partnership),
                ..TableBrowserFilter::default()
            },
        })
        .await
        .message
    {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    assert_eq!(only_partnership.tables.len(), 1);
    assert_eq!(only_partnership.tables[0].name, "Ankara Ortili");
    assert!(only_partnership.tables[0].has_password);

    // Filter hide_full = true (excludes both 4-human Izmir and 1-human+3-AI Bursa)
    let open_only = match browser
        .request(ListTables {
            filter: TableBrowserFilter {
                hide_full: true,
                ..TableBrowserFilter::default()
            },
        })
        .await
        .message
    {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    assert_eq!(open_only.tables.len(), 2);
    assert!(
        open_only
            .tables
            .iter()
            .all(|t| t.human_count + t.ai_count < 4)
    );

    // Filter hide_in_progress = true
    let waiting_only = match browser
        .request(ListTables {
            filter: TableBrowserFilter {
                hide_in_progress: true,
                ..TableBrowserFilter::default()
            },
        })
        .await
        .message
    {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    assert_eq!(waiting_only.tables.len(), 3);
    assert!(waiting_only.tables.iter().all(|t| !t.in_progress));

    // Filter hide_password_protected = true
    let no_pw = match browser
        .request(ListTables {
            filter: TableBrowserFilter {
                hide_password_protected: true,
                ..TableBrowserFilter::default()
            },
        })
        .await
        .message
    {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    assert_eq!(no_pw.tables.len(), 3);
    assert!(no_pw.tables.iter().all(|t| !t.has_password));

    // Search query matching host username (case-insensitive)
    let by_host = match browser
        .request(ListTables {
            filter: TableBrowserFilter {
                search_query: Some("hostistanbul".to_owned()),
                ..TableBrowserFilter::default()
            },
        })
        .await
        .message
    {
        ServerMessage::TableList(list) => list,
        other => panic!("expected TableList, got {other:?}"),
    };
    assert_eq!(by_host.tables.len(), 1);
    assert_eq!(by_host.tables[0].name, "Istanbul Klasik");

    // Keep filler sockets alive until assertions complete
    drop(fillers);
}

#[tokio::test]
async fn friend_table_room_code_password_rule_customization_and_ai_fill_over_ws() {
    let harness = TestHarness::spawn(fast_match_config(), Some(202)).await;
    let url = harness.ws_url();

    let mut host = WsClient::connect_and_register(&url, "FriendHost", "fp-fr-host").await;
    let mut guest = WsClient::connect_and_register(&url, "FriendGuest", "fp-fr-guest").await;

    let mut custom_rules = TableRuleConfig::okey101(Okey101Config::solo(FoldingMode::Folding));
    custom_rules.fill_empty_with_ai = true;
    custom_rules.ai_difficulty = Some("hard".to_owned());
    custom_rules.turn_timeout_secs = 45;

    let joined_host = match host
        .request(CreateTable {
            name: "Katlamali Arkadas Masasi".to_owned(),
            kind: TableKind::FriendTable,
            password: Some("Kahve101!".to_owned()),
            rules: custom_rules,
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };

    let room_code = joined_host
        .table
        .room_code
        .clone()
        .expect("FriendTable must generate an OKY-XXXX room_code");
    assert!(room_code.as_str().starts_with("OKY-"));
    assert_eq!(room_code.suffix().len(), 4);
    assert!(
        room_code
            .suffix()
            .as_bytes()
            .iter()
            .all(|b| ROOM_CODE_ALPHABET.as_bytes().contains(b)),
        "room code suffix must use unambiguous alphabet: {room_code}"
    );
    assert!(joined_host.table.has_password);
    assert_eq!(joined_host.table.rules.turn_timeout_secs, 45);
    assert_eq!(
        joined_host
            .table
            .rules
            .okey101_config
            .as_ref()
            .map(|c| c.folding),
        Some(FoldingMode::Folding)
    );

    // Unknown valid-format room code -> RoomCodeInvalid
    let unknown_code = if room_code.as_str() == "OKY-2222" {
        RoomCode::parse("OKY-3333").unwrap()
    } else {
        RoomCode::parse("OKY-2222").unwrap()
    };
    match guest
        .request(JoinByRoomCode {
            room_code: unknown_code,
            password: Some("Kahve101!".to_owned()),
        })
        .await
        .message
    {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::RoomCodeInvalid),
        other => panic!("expected RoomCodeInvalid, got {other:?}"),
    }

    // Missing password on JoinByRoomCode -> WrongTablePassword
    match guest
        .request(JoinByRoomCode {
            room_code: room_code.clone(),
            password: None,
        })
        .await
        .message
    {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::WrongTablePassword),
        other => panic!("expected WrongTablePassword, got {other:?}"),
    }

    // Wrong password on JoinByRoomCode -> WrongTablePassword
    match guest
        .request(JoinByRoomCode {
            room_code: room_code.clone(),
            password: Some("YanlisSifre".to_owned()),
        })
        .await
        .message
    {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::WrongTablePassword),
        other => panic!("expected WrongTablePassword, got {other:?}"),
    }

    // Wrong password on direct JoinTable -> also WrongTablePassword
    match guest
        .request(JoinTable {
            table_id: joined_host.table.table_id.clone(),
            password: Some("YanlisSifre".to_owned()),
        })
        .await
        .message
    {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::WrongTablePassword),
        other => panic!("expected WrongTablePassword on JoinTable, got {other:?}"),
    }

    // Valid JoinByRoomCode succeeds -> TableJoined for guest + TableUpdated broadcast to host
    let joined_guest = match guest
        .request(JoinByRoomCode {
            room_code: room_code.clone(),
            password: Some("Kahve101!".to_owned()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    assert_eq!(joined_guest.your_seat, Seat::East);
    assert_eq!(joined_guest.table.table_id, joined_host.table.table_id);
    assert_eq!(joined_guest.table.room_code, Some(room_code.clone()));

    let (_, host_update) = host.recv(Duration::from_secs(2)).await;
    match host_update.message {
        ServerMessage::TableUpdated(updated) => {
            assert!(matches!(
                updated.table.seats[Seat::East.index()].occupant,
                SeatOccupant::Human { .. }
            ));
        }
        other => panic!("expected TableUpdated on host, got {other:?}"),
    }

    // Host starts match with 2 humans seated -> North & West are filled with Hard AI bots!
    let started_update = match host
        .request(StartTableMatch {
            table_id: joined_host.table.table_id.clone(),
        })
        .await
        .message
    {
        ServerMessage::TableUpdated(u) => u.table,
        other => panic!("expected TableUpdated on StartTableMatch, got {other:?}"),
    };
    assert!(started_update.in_progress);
    for ai_seat in [Seat::North, Seat::West] {
        match &started_update.seats[ai_seat.index()].occupant {
            SeatOccupant::AiBot {
                difficulty,
                replacing_account_id,
            } => {
                assert_eq!(difficulty, "hard");
                assert!(replacing_account_id.is_none());
            }
            other => panic!("expected permanent Hard AiBot at {ai_seat:?}, got {other:?}"),
        }
    }

    // Guest receives MatchStateSync with Okey101 view
    let mut saw_okey101_sync = false;
    for _ in 0..8 {
        if let Some(env) = guest.try_recv(Duration::from_millis(500)).await
            && let ServerMessage::MatchStateSync(sync) = env.message
        {
            assert!(matches!(sync.view, PlayerView::Okey101(_)));
            saw_okey101_sync = true;
            break;
        }
    }
    assert!(
        saw_okey101_sync,
        "guest must receive Okey101 MatchStateSync"
    );

    // Joining an already-started / full FriendTable via room code -> TableFull
    let mut latecomer = WsClient::connect_and_register(&url, "LateGuest", "fp-fr-late").await;
    match latecomer
        .request(JoinByRoomCode {
            room_code,
            password: Some("Kahve101!".to_owned()),
        })
        .await
        .message
    {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::TableFull),
        other => panic!("expected TableFull for late JoinByRoomCode, got {other:?}"),
    }
}

#[tokio::test]
async fn quick_chat_cooldown_per_seat_mute_and_reconnect_persistence_over_ws() {
    let harness = TestHarness::spawn(fast_match_config(), Some(303)).await;
    let url = harness.ws_url();

    let mut seat_a = WsClient::connect_and_register(&url, "ChatSouth", "fp-qc-a").await;
    let mut seat_b = WsClient::connect_and_register(&url, "ChatEast", "fp-qc-b").await;
    let mut seat_c = WsClient::connect_and_register(&url, "ChatNorth", "fp-qc-c").await;
    let mut outsider = WsClient::connect_and_register(&url, "ChatOutsider", "fp-qc-out").await;

    let joined_a = match seat_a
        .request(CreateTable {
            name: "Kalip Sohbet Masasi".to_owned(),
            kind: TableKind::PublicCasual,
            password: None,
            rules: TableRuleConfig::classic(ClassicConfig::solo()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    let table_id = joined_a.table.table_id.clone();

    let joined_b = match seat_b
        .request(JoinTable {
            table_id: table_id.clone(),
            password: None,
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined for B, got {other:?}"),
    };
    let b_reconnect_token = joined_b.reconnect_token;

    let joined_c = match seat_c
        .request(JoinTable {
            table_id: table_id.clone(),
            password: None,
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined for C, got {other:?}"),
    };
    assert_eq!(joined_c.your_seat, Seat::North);

    seat_a.drain_pending().await;
    seat_b.drain_pending().await;
    seat_c.drain_pending().await;

    // Unseated outsider cannot send quick chat or mutate mute state
    match outsider
        .request(SendQuickChat {
            table_id: table_id.clone(),
            phrase: QuickChatPhrase::GoodLuck,
        })
        .await
        .message
    {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::PlayerNotSeated),
        other => panic!("expected PlayerNotSeated for outsider, got {other:?}"),
    }

    // 1. Seat A sends GoodLuck -> all 3 unmuted seats (including sender A) receive QuickChatBroadcast
    let reply_a = seat_a
        .request(SendQuickChat {
            table_id: table_id.clone(),
            phrase: QuickChatPhrase::GoodLuck,
        })
        .await;
    match reply_a.message {
        ServerMessage::QuickChatBroadcast(b) => {
            assert_eq!(b.from_seat, Seat::South);
            assert_eq!(b.from_username, "ChatSouth");
            assert_eq!(b.phrase, QuickChatPhrase::GoodLuck);
            assert!(b.sent_at_ms > 0);
        }
        other => panic!("expected QuickChatBroadcast for sender A, got {other:?}"),
    }
    for (label, client) in [("B", &mut seat_b), ("C", &mut seat_c)] {
        let (_, env) = client.recv(Duration::from_secs(2)).await;
        match env.message {
            ServerMessage::QuickChatBroadcast(b) => {
                assert_eq!(b.from_seat, Seat::South);
                assert_eq!(b.phrase, QuickChatPhrase::GoodLuck);
            }
            other => panic!("expected QuickChatBroadcast for {label}, got {other:?}"),
        }
    }

    // 2. Immediate second send by Seat A -> rejected with ChatCooldownActive & retry_after_ms > 0
    match seat_a
        .request(SendQuickChat {
            table_id: table_id.clone(),
            phrase: QuickChatPhrase::NiceMove,
        })
        .await
        .message
    {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::ChatCooldownActive);
            assert!(
                err.retry_after_ms.unwrap_or(0) > 0,
                "cooldown rejection must include positive retry_after_ms"
            );
        }
        other => panic!("expected ChatCooldownActive, got {other:?}"),
    }
    assert!(
        seat_b.try_recv(Duration::from_millis(40)).await.is_none(),
        "rate-limited quick chat must not broadcast"
    );

    // 3. Seat B mutes Seat West & Seat South -> deterministic MuteStateUpdated ordering
    match seat_b
        .request(SetSeatMute {
            table_id: table_id.clone(),
            target_seat: Seat::West,
            muted: true,
        })
        .await
        .message
    {
        ServerMessage::MuteStateUpdated(m) => assert_eq!(m.muted_seats, vec![Seat::West]),
        other => panic!("expected MuteStateUpdated, got {other:?}"),
    }
    match seat_b
        .request(SetSeatMute {
            table_id: table_id.clone(),
            target_seat: Seat::South,
            muted: true,
        })
        .await
        .message
    {
        ServerMessage::MuteStateUpdated(m) => {
            assert_eq!(m.muted_seats, vec![Seat::South, Seat::West]);
        }
        other => panic!("expected MuteStateUpdated, got {other:?}"),
    }
    match seat_b
        .request(SetSeatMute {
            table_id: table_id.clone(),
            target_seat: Seat::West,
            muted: false,
        })
        .await
        .message
    {
        ServerMessage::MuteStateUpdated(m) => assert_eq!(m.muted_seats, vec![Seat::South]),
        other => panic!("expected MuteStateUpdated, got {other:?}"),
    }

    // 4. After cooldown elapses, Seat A sends WellPlayed -> C receives it, muted B does NOT!
    tokio::time::sleep(Duration::from_millis(140)).await;
    let reply_a2 = seat_a
        .request(SendQuickChat {
            table_id: table_id.clone(),
            phrase: QuickChatPhrase::WellPlayed,
        })
        .await;
    assert!(matches!(
        reply_a2.message,
        ServerMessage::QuickChatBroadcast(_)
    ));
    let (_, env_c) = seat_c.recv(Duration::from_secs(2)).await;
    match env_c.message {
        ServerMessage::QuickChatBroadcast(b) => {
            assert_eq!(b.from_seat, Seat::South);
            assert_eq!(b.phrase, QuickChatPhrase::WellPlayed);
        }
        other => panic!("expected QuickChatBroadcast on unmuted C, got {other:?}"),
    }
    assert!(
        seat_b.try_recv(Duration::from_millis(80)).await.is_none(),
        "muted Seat B must NOT receive QuickChatBroadcast from Seat A"
    );

    // 5. Start match, disconnect Seat B, reconnect Seat B -> mute state MUST persist!
    let _ = seat_a
        .request(StartTableMatch {
            table_id: table_id.clone(),
        })
        .await;
    seat_a.drain_pending().await;
    seat_b.drain_pending().await;
    seat_c.drain_pending().await;

    let _ = seat_b.ws.close(None).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = seat_b.open_fresh_socket_and_resume(&url).await;
    let rec = seat_b
        .request(ReconnectTable {
            table_id: table_id.clone(),
            reconnect_token: b_reconnect_token,
        })
        .await;
    assert!(matches!(rec.message, ServerMessage::Reconnected(_)));

    seat_a.drain_pending().await;
    seat_b.drain_pending().await;
    seat_c.drain_pending().await;

    tokio::time::sleep(Duration::from_millis(140)).await;
    let _ = seat_a
        .request(SendQuickChat {
            table_id: table_id.clone(),
            phrase: QuickChatPhrase::GoodGame,
        })
        .await;
    let (_, env_c2) = seat_c.recv(Duration::from_secs(2)).await;
    assert!(matches!(
        env_c2.message,
        ServerMessage::QuickChatBroadcast(_)
    ));
    assert!(
        seat_b.try_recv(Duration::from_millis(80)).await.is_none(),
        "mute state must persist across reconnects"
    );

    // 6. Seat B unmutes Seat A -> subsequent quick chat reaches Seat B again
    match seat_b
        .request(SetSeatMute {
            table_id: table_id.clone(),
            target_seat: Seat::South,
            muted: false,
        })
        .await
        .message
    {
        ServerMessage::MuteStateUpdated(m) => assert!(m.muted_seats.is_empty()),
        other => panic!("expected empty MuteStateUpdated, got {other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(140)).await;
    let _ = seat_a
        .request(SendQuickChat {
            table_id: table_id.clone(),
            phrase: QuickChatPhrase::Rematch,
        })
        .await;
    let (_, env_b) = seat_b.recv(Duration::from_secs(2)).await;
    match env_b.message {
        ServerMessage::QuickChatBroadcast(b) => {
            assert_eq!(b.from_seat, Seat::South);
            assert_eq!(b.phrase, QuickChatPhrase::Rematch);
        }
        other => panic!("expected QuickChatBroadcast after unmute, got {other:?}"),
    }
}

#[tokio::test]
async fn server_verified_online_achievements_and_rarest_badge_lifecycle_over_ws() {
    let harness = TestHarness::spawn(fast_match_config(), Some(42)).await;
    let url = harness.ws_url();

    // Seed background population in the achievement store BEFORE the match finishes:
    // - 5 other active accounts (active 5 days ago) who ALREADY unlocked FirstClassicWin and
    //   OnlineFirstVictory, making those common across active players.
    // - 10 dormant accounts (active 250 days ago, >180d TTL) who unlocked OnlineSocialHost;
    //   these dormant accounts MUST NOT dilute active-player rarity!
    let now = Utc::now();
    for _ in 0..5 {
        let active_peer = Uuid::new_v4();
        harness
            .achievement_store
            .set_account_last_active_at(active_peer, now - ChronoDuration::days(5));
        harness.achievement_store.seed_unlock(
            active_peer,
            AchievementId::FirstClassicWin,
            now - ChronoDuration::days(5),
        );
        harness.achievement_store.seed_unlock(
            active_peer,
            AchievementId::OnlineFirstVictory,
            now - ChronoDuration::days(5),
        );
    }
    for _ in 0..10 {
        let dormant = Uuid::new_v4();
        harness
            .achievement_store
            .set_account_last_active_at(dormant, now - ChronoDuration::days(250));
        harness.achievement_store.seed_unlock(
            dormant,
            AchievementId::OnlineSocialHost,
            now - ChronoDuration::days(250),
        );
    }

    // Seat 4 real human accounts at an unranked FriendTable (Classic Solo) and play a complete
    // online round over live WebSockets using legal AI-suggested moves until a human wins!
    let mut clients = vec![
        WsClient::connect_and_register(&url, "AchSouth", "fp-ach-0").await,
        WsClient::connect_and_register(&url, "AchEast", "fp-ach-1").await,
        WsClient::connect_and_register(&url, "AchNorth", "fp-ach-2").await,
        WsClient::connect_and_register(&url, "AchWest", "fp-ach-3").await,
    ];

    let joined_host = match clients[0]
        .request(CreateTable {
            name: "Basarim Arkadas Masasi".to_owned(),
            kind: TableKind::FriendTable,
            password: None,
            rules: TableRuleConfig::classic(ClassicConfig::solo()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    let table_id = joined_host.table.table_id.clone();
    let room_code = joined_host
        .table
        .room_code
        .clone()
        .expect("FriendTable must have room code");

    for client in clients.iter_mut().skip(1) {
        let reply = client
            .request(JoinByRoomCode {
                room_code: room_code.clone(),
                password: None,
            })
            .await;
        assert!(matches!(reply.message, ServerMessage::TableJoined(_)));
    }
    for client in &mut clients {
        client.drain_pending().await;
    }

    let _ = clients[0]
        .request(StartTableMatch {
            table_id: table_id.clone(),
        })
        .await;

    // Collect initial MatchStateSync for every seat
    let mut latest_views: [Option<PlayerView>; 4] = [None, None, None, None];
    let mut current_turn_seq = 0_u64;
    let mut received_unlocks: [Option<AchievementsUnlocked>; 4] = [None, None, None, None];

    for (idx, client) in clients.iter_mut().enumerate() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while latest_views[idx].is_none() && tokio::time::Instant::now() < deadline {
            let (_, env) = client.recv(Duration::from_secs(2)).await;
            if let ServerMessage::MatchStateSync(sync) = env.message {
                current_turn_seq = sync.turn_seq;
                latest_views[idx] = Some(sync.view);
            }
        }
        assert!(
            latest_views[idx].is_some(),
            "seat {idx} must receive initial sync"
        );
    }

    // Drive legal gameplay over live WebSockets until the round finishes!
    let mut client_rng = SeededRng::from_u64(999);
    let mut round_finished = false;
    for _step in 0..400 {
        let active_seat = match latest_views[0].as_ref().unwrap() {
            PlayerView::Classic(v) => {
                if matches!(v.turn_phase, libreokey_classic::TurnPhase::Finished) {
                    round_finished = true;
                    break;
                }
                v.current_turn
            }
            PlayerView::Okey101(_) => unreachable!("expected Classic view"),
        };

        let actor_idx = active_seat.index();
        let actor_view = latest_views[actor_idx].as_ref().unwrap();
        let suggested = choose_action(actor_view, AiDifficulty::Hard, &mut client_rng)
            .expect("AI helper must choose a legal action");
        let payload = match suggested {
            SuggestedAction::Classic(a) => GameActionPayload::from(a),
            SuggestedAction::Okey101(a) => GameActionPayload::from(a),
        };

        let _req_id = clients[actor_idx]
            .send(SubmitAction {
                table_id: table_id.clone(),
                turn_seq: current_turn_seq,
                action: payload,
            })
            .await;

        let expected_seq = current_turn_seq + 1;
        for (idx, client) in clients.iter_mut().enumerate() {
            loop {
                let (_, env) = client.recv(Duration::from_secs(3)).await;
                match env.message {
                    ServerMessage::MatchStateSync(sync) => {
                        current_turn_seq = sync.turn_seq;
                        latest_views[idx] = Some(sync.view);
                        if sync.turn_seq >= expected_seq {
                            break;
                        }
                    }
                    ServerMessage::AchievementsUnlocked(ach) => {
                        received_unlocks[idx] = Some(ach);
                    }
                    ServerMessage::Error(err) => {
                        panic!("unexpected error during round at seat {idx}: {err:?}");
                    }
                    _ => {}
                }
            }
        }

        if let Some(PlayerView::Classic(v)) = latest_views[0].as_ref()
            && matches!(v.turn_phase, libreokey_classic::TurnPhase::Finished)
        {
            round_finished = true;
            break;
        }
    }
    assert!(round_finished, "Classic online round must finish cleanly");

    // Collect post-round AchievementsUnlocked push notifications delivered to participants
    for (idx, client) in clients.iter_mut().enumerate() {
        if received_unlocks[idx].is_some() {
            continue;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while tokio::time::Instant::now() < deadline {
            match client.try_recv(Duration::from_millis(100)).await {
                Some(env) => {
                    if let ServerMessage::AchievementsUnlocked(ach) = env.message {
                        received_unlocks[idx] = Some(ach);
                        break;
                    }
                }
                None => break,
            }
        }
    }

    // All 4 human players completed a FriendTable -> at least OnlineSocialHost unlocked for all,
    // and the round winner (if not stock draw) also unlocked FirstClassicWin & OnlineFirstVictory.
    // Let's pick the player who unlocked the most achievements (the winner if won, or seat 0).
    let winner_idx = (0..4)
        .max_by_key(|&i| {
            received_unlocks[i]
                .as_ref()
                .map(|a| a.unlocks.len())
                .unwrap_or(0)
        })
        .unwrap();

    let winner_unlock_msg = received_unlocks[winner_idx]
        .clone()
        .expect("round participant must receive ServerMessage::AchievementsUnlocked");
    assert_eq!(winner_unlock_msg.table_id, Some(table_id.clone()));
    assert!(!winner_unlock_msg.unlocks.is_empty());

    // Verify NO local-only singleplayer achievement ever unlocked on the server
    for ach in received_unlocks.iter().flatten() {
        for unlock in &ach.unlocks {
            assert_ne!(
                unlock.scope,
                AchievementScope::LocalSinglePlayer,
                "server must NEVER unlock local-only singleplayer achievement {:?}",
                unlock.id
            );
            assert_ne!(
                unlock.id.definition().scope,
                AchievementScope::LocalSinglePlayer
            );
        }
    }

    let winner_uuid = clients[winner_idx].account_uuid();
    let unlocked_set: BTreeSet<AchievementId> = harness
        .achievements
        .unlocked_achievements(winner_uuid)
        .await
        .unwrap();
    assert!(
        unlocked_set.contains(&AchievementId::OnlineSocialHost),
        "completing a FriendTable must unlock OnlineSocialHost"
    );
    assert!(
        unlocked_set.contains(&AchievementId::FirstClassicWin),
        "round winner must unlock FirstClassicWin, unlocked={unlocked_set:?}"
    );
    assert!(
        unlocked_set.contains(&AchievementId::OnlineFirstVictory),
        "round winner must unlock OnlineFirstVictory, unlocked={unlocked_set:?}"
    );

    // Verify updated_rarest_badge matches select_rarest_online_badge strictly over active accounts
    // (5 active peers + 4 seated players = 9 active accounts; 10 dormant accounts EXCLUDED!)
    let active_prevalence = harness.achievements.active_prevalence().await.unwrap();
    assert_eq!(
        active_prevalence.active_player_count, 9,
        "active player cohort must include only active accounts and exclude 10 dormant accounts"
    );
    let expected_badge =
        select_rarest_online_badge(&unlocked_set, &active_prevalence.to_unlock_rates())
            .expect("winner must have a rarest online achievement badge");
    assert_eq!(
        winner_unlock_msg.updated_rarest_badge,
        Some(expected_badge.clone())
    );
    assert_eq!(
        expected_badge.unlock_rate.active_players, 9,
        "badge unlock rate denominator must equal active player count (9), not 19"
    );

    // Verify LoginAccount returns Authenticated.rarest_badge
    let winner_username = clients[winner_idx].username.clone();
    let winner_fp = clients[winner_idx].device_fingerprint.clone();
    let (mut login_ws, _) = connect_async(&url).await.expect("login socket connects");
    let login_reply = send_and_recv_reply(
        &mut login_ws,
        1,
        LoginAccount {
            username: winner_username.clone(),
            password: TEST_PASSWORD.to_owned(),
            device_fingerprint: winner_fp.clone(),
        },
    )
    .await;
    let login_auth = match login_reply.message {
        ServerMessage::Authenticated(auth) => auth,
        other => panic!("expected Authenticated on LoginAccount, got {other:?}"),
    };
    assert_eq!(
        login_auth.rarest_badge,
        Some(expected_badge.clone()),
        "LoginAccount must surface rarest_badge in Authenticated"
    );
    drop(login_ws);

    // Verify ResumeSession returns Authenticated.rarest_badge
    let resumed_auth = clients[winner_idx].open_fresh_socket_and_resume(&url).await;
    assert_eq!(
        resumed_auth.rarest_badge,
        Some(expected_badge.clone()),
        "ResumeSession must surface rarest_badge in Authenticated"
    );

    // Verify TableSnapshot SeatOccupant::Human exposes rarest_badge in TableJoined, TableUpdated,
    // and Reconnected!
    let mut observer = WsClient::connect_and_register(&url, "BadgeObserver", "fp-ach-obs").await;
    // Observer is now active too (10 active accounts), so recompute expected badge cleanly
    let expected_after_observer = harness
        .achievements
        .rarest_badge_for_account(winner_uuid)
        .await
        .unwrap()
        .expect("badge must still exist");

    let new_joined = match clients[winner_idx]
        .request(CreateTable {
            name: "Rozet Masasi".to_owned(),
            kind: TableKind::PublicCasual,
            password: None,
            rules: TableRuleConfig::classic(ClassicConfig::solo()),
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    assert_seat_badge(
        &new_joined.table,
        Seat::South,
        Some(&expected_after_observer),
        "TableJoined",
    );

    let observer_joined = match observer
        .request(JoinTable {
            table_id: new_joined.table.table_id.clone(),
            password: None,
        })
        .await
        .message
    {
        ServerMessage::TableJoined(j) => *j,
        other => panic!("expected TableJoined for observer, got {other:?}"),
    };
    assert_seat_badge(
        &observer_joined.table,
        Seat::South,
        Some(&expected_after_observer),
        "Observer TableJoined",
    );

    let (_, host_updated) = clients[winner_idx].recv(Duration::from_secs(2)).await;
    match host_updated.message {
        ServerMessage::TableUpdated(u) => {
            assert_seat_badge(
                &u.table,
                Seat::South,
                Some(&expected_after_observer),
                "TableUpdated",
            );
        }
        other => panic!("expected TableUpdated, got {other:?}"),
    }

    // Start match, disconnect winner, and verify Reconnected snapshot preserves rarest_badge
    let _ = clients[winner_idx]
        .request(StartTableMatch {
            table_id: new_joined.table.table_id.clone(),
        })
        .await;
    let _ = clients[winner_idx].ws.close(None).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = clients[winner_idx].open_fresh_socket_and_resume(&url).await;

    let reconnected = match clients[winner_idx]
        .request(ReconnectTable {
            table_id: new_joined.table.table_id.clone(),
            reconnect_token: new_joined.reconnect_token,
        })
        .await
        .message
    {
        ServerMessage::Reconnected(r) => *r,
        other => panic!("expected Reconnected, got {other:?}"),
    };
    assert_seat_badge(
        &reconnected.table,
        Seat::South,
        Some(&expected_after_observer),
        "Reconnected",
    );
}

fn assert_seat_badge(
    table: &TableSnapshot,
    seat: Seat,
    expected: Option<&libreokey_achievements::RarestBadgeSelection>,
    context: &str,
) {
    match &table.seats[seat.index()].occupant {
        SeatOccupant::Human { rarest_badge, .. } => {
            assert_eq!(
                rarest_badge.as_ref(),
                expected,
                "{context}: unexpected rarest_badge on {seat:?}"
            );
        }
        other => panic!("{context}: expected Human occupant at {seat:?}, got {other:?}"),
    }
}
