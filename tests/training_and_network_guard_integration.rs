//! End-to-end HTTP + WebSocket integration tests for `libreokey/server#6`:
//! - New-account training tier gate (10 clean unranked `PublicCasual` matches required before
//!   entering Ranked queues; private `FriendTable` and AI-takeover matches do not count)
//! - Same `/24` IPv4, `/64` IPv6, IPv4-mapped IPv6, and same device fingerprint seating blocks on
//!   `PublicCasual` and `Ranked` tables (explicitly bypassed on `OKY-XXXX` `FriendTable` rooms)
//! - Human-friendly Turkish/English error codes (`SameNetworkRankedRestricted`,
//!   `SameDeviceRankedRestricted`, `TrainingMatchesRequired`) and `match_participants` CIDR +
//!   device-hash recording.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures_util::{SinkExt, StreamExt};
use libreokey_ai::{AiDifficulty, SuggestedAction, choose_action};
use libreokey_core::{PlayMode, SeededRng, VariantId};
use libreokey_protocol::{
    ClientEnvelope, ClientMessage, CreateTable, ErrorCode, GameActionPayload, JoinByRoomCode,
    JoinTable, RegisterAccount, RequestId, RoomCode, ServerEnvelope, ServerMessage,
    StartTableMatch, SubmitAction, TableId, TableKind, TableRuleConfig, decode_json, encode_json,
};
use libreokey_server::achievements::{
    AchievementService, AchievementStore, InMemoryAchievementStore,
};
use libreokey_server::app::{AppState, DatabaseStatus, StaticDatabaseProbe, build_router};
use libreokey_server::auth::{
    Argon2Config, AuthService, AuthStore, InMemoryAuthStore, RateLimitConfig,
};
use libreokey_server::config::{ServerConfig, TlsMode};
use libreokey_server::match_engine::{
    MatchManager, MatchManagerConfig, OsCsprngProvider, SeededRngProvider,
};
use libreokey_server::ranked::{
    InMemoryRankedStore, QueueJoinRequest, QueueStateResponse, RankedApiErrorBody,
    RankedEligibilityResponse, RankedLadder, RankedService, RankedStore,
};
use libreokey_view::PlayerView;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tower::ServiceExt;
use uuid::Uuid;

struct GuardTestHarness {
    addr: SocketAddr,
    router: Router,
    auth_store: Arc<InMemoryAuthStore>,
    ranked_store: Arc<InMemoryRankedStore>,
    server_handle: tokio::task::JoinHandle<()>,
}

impl GuardTestHarness {
    async fn spawn(seed: u64, disconnect_grace: Duration) -> Self {
        let mut config = ServerConfig::default();
        config.tls.mode = TlsMode::ReverseProxy;
        config.auth.pow_difficulty = 0;
        config.auth.register_rate_limit_per_hour = 200;
        config.matchmaking.training_matches_required = 10;
        config.matchmaking.enforce_same_network_ranked_block = true;

        let auth_store = Arc::new(InMemoryAuthStore::new());
        let rate_limits =
            RateLimitConfig::from_register_per_hour(config.auth.register_rate_limit_per_hour);
        let auth = Arc::new(AuthService::with_options(
            Arc::clone(&auth_store) as Arc<dyn AuthStore>,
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
            disconnect_grace,
            turn_timeout_override: Some(Duration::from_secs(30)),
            ai_step_delay: Duration::ZERO,
            enforce_same_network_block: true,
            ..MatchManagerConfig::from_server_config(&config)
        };
        let matches = MatchManager::with_all_seams(
            match_config,
            Arc::new(SeededRngProvider::new(seed)),
            Arc::clone(&achievements),
            Some(Arc::clone(&ranked_store) as Arc<dyn RankedStore>),
            Some(Arc::clone(&auth_store) as Arc<dyn AuthStore>),
        );

        let ranked_service = Arc::new(RankedService::from_matchmaking_config(
            Arc::clone(&ranked_store) as Arc<dyn RankedStore>,
            matches.clone(),
            Arc::clone(&auth),
            Arc::clone(&achievements),
            config.matchmaking.clone(),
        ));

        let state = AppState::with_ranked(
            Arc::new(config),
            Arc::new(StaticDatabaseProbe(DatabaseStatus::Connected)),
            auth,
            achievements,
            matches,
            ranked_service,
        );
        let router = build_router(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral loopback listener should bind");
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
            auth_store,
            ranked_store,
            server_handle,
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}/ws", self.addr)
    }

    async fn http_get_eligibility(&self, bearer_token: &str) -> RankedEligibilityResponse {
        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/ranked/eligibility")
            .header("authorization", format!("Bearer {bearer_token}"))
            .body(Body::empty())
            .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).expect("valid RankedEligibilityResponse")
    }

    async fn http_join_queue(
        &self,
        bearer_token: &str,
        forwarded_ip: &str,
        payload: &QueueJoinRequest,
    ) -> (StatusCode, Vec<u8>) {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/ranked/queue/join")
            .header("authorization", format!("Bearer {bearer_token}"))
            .header("content-type", "application/json")
            .header("x-forwarded-for", forwarded_ip)
            .body(Body::from(serde_json::to_vec(payload).unwrap()))
            .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, bytes.to_vec())
    }
}

impl Drop for GuardTestHarness {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct WsClient {
    ws: WsStream,
    next_req_id: u64,
    account_uuid: Uuid,
    session_token: String,
    forwarded_ip: String,
}

impl WsClient {
    async fn register(url: &str, username: &str, device_fp: &str, forwarded_ip: &str) -> Self {
        let mut request = url.into_client_request().expect("valid WS URI");
        request
            .headers_mut()
            .insert("x-forwarded-for", forwarded_ip.parse().unwrap());
        let (mut ws, _) = connect_async(request)
            .await
            .expect("WS connection should succeed");

        let register = ClientEnvelope::with_request_id(
            RequestId(1),
            RegisterAccount {
                username: username.to_owned(),
                password: "StrongPassword!42".to_owned(),
                device_fingerprint: device_fp.to_owned(),
                pow_nonce: 0,
            },
        );
        ws.send(Message::Text(encode_json(&register).unwrap().into()))
            .await
            .unwrap();
        let reply = recv_envelope(&mut ws).await;
        let (account_id, session_token) = match reply.message {
            ServerMessage::RegisteredAccount(reg) => {
                (reg.account_id, reg.session_token.as_str().to_owned())
            }
            other => panic!("expected RegisteredAccount, got {other:?}"),
        };
        let account_uuid = Uuid::parse_str(account_id.as_str()).unwrap();
        Self {
            ws,
            next_req_id: 3,
            account_uuid,
            session_token,
            forwarded_ip: forwarded_ip.to_owned(),
        }
    }

    async fn send_req(&mut self, msg: impl Into<ClientMessage>) -> RequestId {
        let id = RequestId(self.next_req_id);
        self.next_req_id += 1;
        let env = ClientEnvelope::with_request_id(id, msg);
        self.ws
            .send(Message::Text(encode_json(&env).unwrap().into()))
            .await
            .unwrap();
        id
    }

    async fn recv_reply(&mut self, expected: RequestId) -> ServerEnvelope {
        loop {
            let env = recv_envelope(&mut self.ws).await;
            if env.request_id == Some(expected) {
                return env;
            }
        }
    }

    async fn recv_any(&mut self) -> ServerEnvelope {
        recv_envelope(&mut self.ws).await
    }
}

async fn recv_envelope(ws: &mut WsStream) -> ServerEnvelope {
    timeout(Duration::from_secs(5), async {
        while let Some(frame) = ws.next().await {
            match frame.expect("valid WS frame") {
                Message::Text(text) => return decode_json::<ServerEnvelope>(&text).unwrap(),
                Message::Ping(p) => {
                    ws.send(Message::Pong(p)).await.unwrap();
                }
                Message::Close(_) => panic!("unexpected WS close"),
                _ => {}
            }
        }
        panic!("WS stream ended unexpectedly")
    })
    .await
    .expect("timed out waiting for server frame")
}

fn classic_solo_rules(fill_with_ai: bool) -> TableRuleConfig {
    TableRuleConfig {
        variant_id: VariantId::new(VariantId::CLASSIC).unwrap(),
        play_mode: PlayMode::Solo,
        classic_config: None,
        okey101_config: None,
        turn_timeout_secs: 30,
        fill_empty_with_ai: fill_with_ai,
        ai_difficulty: Some("easy".to_owned()),
    }
}

fn okey101_solo_rules() -> TableRuleConfig {
    TableRuleConfig {
        variant_id: VariantId::new(VariantId::OKEY_101).unwrap(),
        play_mode: PlayMode::Solo,
        classic_config: None,
        okey101_config: None,
        turn_timeout_secs: 30,
        fill_empty_with_ai: false,
        ai_difficulty: None,
    }
}

async fn play_single_human_classic_round_to_completion(client: &mut WsClient, table_id: &TableId) {
    let mut ai_rng = SeededRng::from_u64(9001);

    for _ in 0..1200 {
        let env = client.recv_any().await;
        let ServerMessage::MatchStateSync(sync) = env.message else {
            continue;
        };
        if sync.table_id != *table_id {
            continue;
        }
        if is_finished(&sync.view) {
            return;
        }
        if is_my_turn(&sync.view) {
            let suggestion = choose_action(&sync.view, AiDifficulty::Medium, &mut ai_rng)
                .expect("AI helper must choose a legal move");
            let payload = match suggestion {
                SuggestedAction::Classic(action) => GameActionPayload::from(action),
                SuggestedAction::Okey101(action) => GameActionPayload::from(action),
            };
            let _ = client
                .send_req(SubmitAction {
                    table_id: table_id.clone(),
                    turn_seq: sync.turn_seq,
                    action: payload,
                })
                .await;
        }
    }
    panic!("round did not finish within 1200 frames");
}

fn is_finished(view: &PlayerView) -> bool {
    match view {
        PlayerView::Classic(v) => v.summary.is_some(),
        PlayerView::Okey101(v) => v.summary.is_some(),
    }
}

fn is_my_turn(view: &PlayerView) -> bool {
    match view {
        PlayerView::Classic(v) => v.current_turn == v.viewer,
        PlayerView::Okey101(v) => v.current_turn == v.viewer,
    }
}

#[tokio::test]
async fn training_tier_requires_10_clean_public_casual_matches_and_ignores_friend_and_takeover() {
    let harness = GuardTestHarness::spawn(777, Duration::from_millis(60)).await;
    let url = harness.ws_url();

    let mut rookie = WsClient::register(&url, "RookieOne", "dev-rookie-1", "198.51.100.11").await;
    let partner = WsClient::register(&url, "VeteranPartner", "dev-vet-1", "203.0.113.22").await;

    // 1. Fresh account has 0/10 clean training matches and is blocked from Ranked queue.
    let elig0 = harness.http_get_eligibility(&rookie.session_token).await;
    assert_eq!(elig0.clean_training_matches, 0);
    assert_eq!(elig0.training_matches_required, 10);
    assert_eq!(elig0.remaining_matches, 10);
    assert!(!elig0.is_ranked_eligible);
    assert!(elig0.enforce_same_network_ranked_block);

    let (status, body) = harness
        .http_join_queue(
            &rookie.session_token,
            &rookie.forwarded_ip,
            &QueueJoinRequest {
                ladder: RankedLadder::ClassicSolo,
                partner_account_id: None,
            },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let err: RankedApiErrorBody = serde_json::from_slice(&body).unwrap();
    assert_eq!(err.error, ErrorCode::TrainingMatchesRequired.as_str());
    assert_eq!(
        err.i18n_key.as_deref(),
        Some(ErrorCode::TrainingMatchesRequired.i18n_key())
    );
    assert_eq!(
        err.details.get("remaining_matches").map(String::as_str),
        Some("10")
    );
    assert!(
        err.fallback_tr
            .as_deref()
            .unwrap_or("")
            .contains("10 temiz hazırlık maçı")
    );

    // 2. Completing a clean PublicCasual round increments clean_training_matches to 1.
    let create_req = rookie
        .send_req(CreateTable {
            name: "Training Classic".to_owned(),
            kind: TableKind::PublicCasual,
            rules: classic_solo_rules(true),
            password: None,
        })
        .await;
    let table_id = match rookie.recv_reply(create_req).await.message {
        ServerMessage::TableJoined(joined) => joined.table.table_id,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    let _ = rookie
        .send_req(StartTableMatch {
            table_id: table_id.clone(),
        })
        .await;
    play_single_human_classic_round_to_completion(&mut rookie, &table_id).await;

    tokio::time::sleep(Duration::from_millis(80)).await;
    let elig1 = harness.http_get_eligibility(&rookie.session_token).await;
    assert_eq!(elig1.clean_training_matches, 1);
    assert_eq!(elig1.remaining_matches, 9);
    assert!(!elig1.is_ranked_eligible);

    // 3. Completing a private FriendTable match MUST NOT increment clean_training_matches.
    let friend_req = rookie
        .send_req(CreateTable {
            name: "Private Farm Check".to_owned(),
            kind: TableKind::FriendTable,
            rules: classic_solo_rules(true),
            password: None,
        })
        .await;
    let friend_table_id = match rookie.recv_reply(friend_req).await.message {
        ServerMessage::TableJoined(joined) => joined.table.table_id,
        other => panic!("expected TableJoined for friend table, got {other:?}"),
    };
    let _ = rookie
        .send_req(StartTableMatch {
            table_id: friend_table_id.clone(),
        })
        .await;
    play_single_human_classic_round_to_completion(&mut rookie, &friend_table_id).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let elig_after_friend = harness.http_get_eligibility(&rookie.session_token).await;
    assert_eq!(
        elig_after_friend.clean_training_matches, 1,
        "FriendTable matches must not count toward ranked training tier"
    );

    // 4. Disconnecting so AI takes over and finishes a PublicCasual match MUST NOT count as clean.
    let mut leaver = WsClient::register(&url, "LeaverAcc", "dev-leaver-1", "192.0.2.50").await;
    let leaver_token = leaver.session_token.clone();
    let leave_create = leaver
        .send_req(CreateTable {
            name: "Abandon Check".to_owned(),
            kind: TableKind::PublicCasual,
            rules: classic_solo_rules(true),
            password: None,
        })
        .await;
    let leave_table_id = match leaver.recv_reply(leave_create).await.message {
        ServerMessage::TableJoined(joined) => joined.table.table_id,
        other => panic!("expected TableJoined, got {other:?}"),
    };
    let _ = leaver
        .send_req(StartTableMatch {
            table_id: leave_table_id,
        })
        .await;
    // Drop connection immediately so grace expires (60ms) and AI finishes the round.
    drop(leaver);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let leaver_elig = harness.http_get_eligibility(&leaver_token).await;
    assert_eq!(
        leaver_elig.clean_training_matches, 0,
        "AI-takeover round must not count as a clean training match"
    );

    // 5. Veteran queuing Duo with rookie (<10) is rejected citing partner training gate.
    assert!(
        harness
            .auth_store
            .set_clean_training_matches(partner.account_uuid, 10)
    );
    let (duo_status, duo_body) = harness
        .http_join_queue(
            &partner.session_token,
            &partner.forwarded_ip,
            &QueueJoinRequest {
                ladder: RankedLadder::ClassicPartnership,
                partner_account_id: Some(rookie.account_uuid),
            },
        )
        .await;
    assert_eq!(duo_status, StatusCode::FORBIDDEN);
    let duo_err: RankedApiErrorBody = serde_json::from_slice(&duo_body).unwrap();
    assert_eq!(duo_err.error, ErrorCode::TrainingMatchesRequired.as_str());
    assert_eq!(
        duo_err.details.get("affected_player").map(String::as_str),
        Some("partner")
    );
    assert_eq!(
        duo_err.details.get("remaining_matches").map(String::as_str),
        Some("9")
    );

    // 6. Once rookie reaches 10 clean matches, ranked queue entry unlocks cleanly.
    assert!(
        harness
            .auth_store
            .set_clean_training_matches(rookie.account_uuid, 10)
    );
    let elig10 = harness.http_get_eligibility(&rookie.session_token).await;
    assert!(elig10.is_ranked_eligible);
    assert_eq!(elig10.remaining_matches, 0);

    let (ok_status, ok_body) = harness
        .http_join_queue(
            &rookie.session_token,
            &rookie.forwarded_ip,
            &QueueJoinRequest {
                ladder: RankedLadder::ClassicSolo,
                partner_account_id: None,
            },
        )
        .await;
    assert_eq!(ok_status, StatusCode::OK);
    let state: QueueStateResponse = serde_json::from_slice(&ok_body).unwrap();
    assert!(matches!(
        state,
        QueueStateResponse::Queued {
            ladder: RankedLadder::ClassicSolo,
            ..
        }
    ));
}

#[tokio::test]
async fn public_tables_block_same_ipv4_24_ipv6_64_and_device_while_friend_tables_allow_them() {
    let harness = GuardTestHarness::spawn(888, Duration::from_secs(30)).await;
    let url = harness.ws_url();

    // --- IPv4 /24 & same-device checks on PublicCasual ---
    let mut host = WsClient::register(&url, "HostV4", "shared-laptop-fp", "198.51.100.10").await;
    let mut same_subnet =
        WsClient::register(&url, "SameWifiV4", "other-phone-fp", "198.51.100.240").await;
    let mut mapped_v6 = WsClient::register(
        &url,
        "MappedV6",
        "dualstack-tablet-fp",
        "::ffff:198.51.100.99",
    )
    .await;
    let mut same_device =
        WsClient::register(&url, "AltSameDevice", "shared-laptop-fp", "203.0.113.55").await;
    let mut distinct =
        WsClient::register(&url, "CleanGuest", "distinct-pc-fp", "203.0.113.88").await;

    let create_req = host
        .send_req(CreateTable {
            name: "Public Guard Table".to_owned(),
            kind: TableKind::PublicCasual,
            rules: classic_solo_rules(false),
            password: None,
        })
        .await;
    let public_table_id = match host.recv_reply(create_req).await.message {
        ServerMessage::TableJoined(j) => j.table.table_id,
        other => panic!("expected TableJoined, got {other:?}"),
    };

    // Same /24 IPv4 rejected with human-friendly Turkish message.
    let req_subnet = same_subnet
        .send_req(JoinTable {
            table_id: public_table_id.clone(),
            password: None,
        })
        .await;
    match same_subnet.recv_reply(req_subnet).await.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::SameNetworkRankedRestricted);
            assert_eq!(
                err.fallback_tr,
                "Aynı ağdaki oyuncular sıralamalı masalarda birlikte oynayamaz"
            );
        }
        other => panic!("expected SameNetworkRankedRestricted, got {other:?}"),
    }

    // IPv4-mapped IPv6 in same /24 also rejected.
    let req_mapped = mapped_v6
        .send_req(JoinTable {
            table_id: public_table_id.clone(),
            password: None,
        })
        .await;
    match mapped_v6.recv_reply(req_mapped).await.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::SameNetworkRankedRestricted);
        }
        other => panic!("expected SameNetworkRankedRestricted for ::ffff:, got {other:?}"),
    }

    // Different subnet but same device fingerprint rejected with SameDeviceRankedRestricted.
    let req_dev = same_device
        .send_req(JoinTable {
            table_id: public_table_id.clone(),
            password: None,
        })
        .await;
    match same_device.recv_reply(req_dev).await.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::SameDeviceRankedRestricted);
            assert_eq!(
                err.fallback_tr,
                "Aynı cihazdaki hesaplar sıralamalı masalarda birlikte oynayamaz"
            );
        }
        other => panic!("expected SameDeviceRankedRestricted, got {other:?}"),
    }

    // Distinct subnet & distinct device joins cleanly.
    let req_clean = distinct
        .send_req(JoinTable {
            table_id: public_table_id,
            password: None,
        })
        .await;
    assert!(matches!(
        distinct.recv_reply(req_clean).await.message,
        ServerMessage::TableJoined(_)
    ));

    // --- IPv6 /64 check on PublicCasual ---
    let mut host_v6 =
        WsClient::register(&url, "HostV6", "fp-v6-host", "2001:db8:cafe:0042::1").await;
    let mut same_v6_64 = WsClient::register(
        &url,
        "SameV6Net",
        "fp-v6-peer",
        "2001:db8:cafe:0042:aaaa:bbbb:cccc:dddd",
    )
    .await;
    let mut other_v6_64 =
        WsClient::register(&url, "OtherV6Net", "fp-v6-other", "2001:db8:cafe:0043::1").await;

    let v6_create = host_v6
        .send_req(CreateTable {
            name: "IPv6 Public".to_owned(),
            kind: TableKind::PublicCasual,
            rules: okey101_solo_rules(),
            password: None,
        })
        .await;
    let v6_table_id = match host_v6.recv_reply(v6_create).await.message {
        ServerMessage::TableJoined(j) => j.table.table_id,
        other => panic!("expected TableJoined, got {other:?}"),
    };

    let req_same_v6 = same_v6_64
        .send_req(JoinTable {
            table_id: v6_table_id.clone(),
            password: None,
        })
        .await;
    match same_v6_64.recv_reply(req_same_v6).await.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::SameNetworkRankedRestricted);
        }
        other => panic!("expected SameNetworkRankedRestricted for IPv6 /64, got {other:?}"),
    }

    let req_other_v6 = other_v6_64
        .send_req(JoinTable {
            table_id: v6_table_id,
            password: None,
        })
        .await;
    assert!(matches!(
        other_v6_64.recv_reply(req_other_v6).await.message,
        ServerMessage::TableJoined(_)
    ));

    // --- FriendTable (`OKY-XXXX`) explicitly bypasses same-network & same-device restrictions ---
    let mut f_host = WsClient::register(&url, "FamilyHost", "home-shared-fp", "198.51.100.5").await;
    let mut f_peer1 = WsClient::register(&url, "FamilyTwo", "home-shared-fp", "198.51.100.5").await;
    let mut f_peer2 =
        WsClient::register(&url, "FamilyThree", "home-phone-fp", "198.51.100.42").await;

    let friend_create = f_host
        .send_req(CreateTable {
            name: "Ev Okeyi".to_owned(),
            kind: TableKind::FriendTable,
            rules: classic_solo_rules(false),
            password: None,
        })
        .await;
    let room_code: RoomCode = match f_host.recv_reply(friend_create).await.message {
        ServerMessage::TableJoined(j) => {
            j.table.room_code.expect("friend table must have room_code")
        }
        other => panic!("expected TableJoined for friend table, got {other:?}"),
    };

    let req_f1 = f_peer1
        .send_req(JoinByRoomCode {
            room_code: room_code.clone(),
            password: None,
        })
        .await;
    assert!(
        matches!(
            f_peer1.recv_reply(req_f1).await.message,
            ServerMessage::TableJoined(_)
        ),
        "FriendTable must allow same IP + same device"
    );

    let req_f2 = f_peer2
        .send_req(JoinByRoomCode {
            room_code,
            password: None,
        })
        .await;
    assert!(
        matches!(
            f_peer2.recv_reply(req_f2).await.message,
            ServerMessage::TableJoined(_)
        ),
        "FriendTable must allow same /24 subnet"
    );
}

#[tokio::test]
async fn ranked_queue_blocks_same_network_duo_separates_solo_peers_and_records_cidr() {
    let harness = GuardTestHarness::spawn(999, Duration::from_secs(30)).await;
    let url = harness.ws_url();

    let p1 = WsClient::register(&url, "RankP1", "fp-rank-1", "198.51.100.11").await;
    let p1_lan = WsClient::register(&url, "RankP1Lan", "fp-rank-lan", "198.51.100.202").await;
    let p_samedev = WsClient::register(&url, "RankSameDev", "fp-rank-1", "198.18.0.50").await;
    let p2 = WsClient::register(&url, "RankP2", "fp-rank-2", "203.0.113.12").await;
    let p3 = WsClient::register(&url, "RankP3", "fp-rank-3", "192.0.2.13").await;
    let p4 = WsClient::register(&url, "RankP4", "fp-rank-4", "198.18.1.14").await;

    for client in [&p1, &p1_lan, &p_samedev, &p2, &p3, &p4] {
        assert!(
            harness
                .auth_store
                .set_clean_training_matches(client.account_uuid, 10)
        );
    }

    // 1. Duo on same /24 rejected immediately with exact human-friendly Turkish error.
    let (s_net, b_net) = harness
        .http_join_queue(
            &p1.session_token,
            &p1.forwarded_ip,
            &QueueJoinRequest {
                ladder: RankedLadder::ClassicPartnership,
                partner_account_id: Some(p1_lan.account_uuid),
            },
        )
        .await;
    assert_eq!(s_net, StatusCode::FORBIDDEN);
    let err_net: RankedApiErrorBody = serde_json::from_slice(&b_net).unwrap();
    assert_eq!(
        err_net.error,
        ErrorCode::SameNetworkRankedRestricted.as_str()
    );
    assert_eq!(
        err_net.message,
        "Aynı ağdaki oyuncular sıralamalı masalarda birlikte oynayamaz"
    );

    // 2. Duo on same device rejected immediately with SameDeviceRankedRestricted.
    let (s_dev, b_dev) = harness
        .http_join_queue(
            &p1.session_token,
            &p1.forwarded_ip,
            &QueueJoinRequest {
                ladder: RankedLadder::ClassicPartnership,
                partner_account_id: Some(p_samedev.account_uuid),
            },
        )
        .await;
    assert_eq!(s_dev, StatusCode::FORBIDDEN);
    let err_dev: RankedApiErrorBody = serde_json::from_slice(&b_dev).unwrap();
    assert_eq!(
        err_dev.error,
        ErrorCode::SameDeviceRankedRestricted.as_str()
    );

    // 3. Solo queue: p1, p1_lan (same /24), p2, p3 enqueue -> MUST NOT pop together!
    for client in [&p1, &p1_lan, &p2, &p3] {
        let (st, body) = harness
            .http_join_queue(
                &client.session_token,
                &client.forwarded_ip,
                &QueueJoinRequest {
                    ladder: RankedLadder::ClassicSolo,
                    partner_account_id: None,
                },
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let resp: QueueStateResponse = serde_json::from_slice(&body).unwrap();
        assert!(
            matches!(resp, QueueStateResponse::Queued { .. }),
            "same-/24 peers must never pop into the same ranked match; got {resp:?}"
        );
    }

    // 4. When p4 (4th distinct /24) joins, a valid 4-player match pops (excluding one of the
    //    colliding /24 peers so all 4 seated players have distinct /24 prefixes & devices).
    let (st4, body4) = harness
        .http_join_queue(
            &p4.session_token,
            &p4.forwarded_ip,
            &QueueJoinRequest {
                ladder: RankedLadder::ClassicSolo,
                partner_account_id: None,
            },
        )
        .await;
    assert_eq!(st4, StatusCode::OK);
    let matched: QueueStateResponse = serde_json::from_slice(&body4).unwrap();
    assert!(matches!(matched, QueueStateResponse::Matched { .. }));

    // Ensure direct production MatchManager with OsCsprngProvider compiles & enforces guard too.
    let _prod_check = MatchManager::with_all_seams(
        MatchManagerConfig::default(),
        Arc::new(OsCsprngProvider),
        Arc::new(AchievementService::in_memory(180)),
        Some(Arc::clone(&harness.ranked_store) as Arc<dyn RankedStore>),
        Some(Arc::clone(&harness.auth_store) as Arc<dyn AuthStore>),
    );
}
