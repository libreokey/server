//! End-to-end live WebSocket integration tests for LibreOkey central authentication.
//!
//! Exercises the full wire protocol (`Hello`, `RegisterAccount`, `LoginAccount`,
//! `ResumeSession`, `RecoverAccount`, Proof-of-Work, username suggestions, per-IP rate limiting,
//! device fingerprint binding, one-time recovery code rotation, and inactive account cleanup)
//! against a live Axum WebSocket server using [`InMemoryAuthStore`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use libreokey_protocol::{
    ClientEnvelope, ClientMessage, ClientPlatform, ErrorCode, Hello, LoginAccount, RecoverAccount,
    RegisterAccount, RequestId, ResumeSession, ServerEnvelope, ServerMessage,
};
use libreokey_server::app::{AppState, DatabaseStatus, StaticDatabaseProbe, build_router};
use libreokey_server::auth::{
    Argon2Config, AuthService, AuthStore, DEFAULT_SUGGESTION_COUNT, InMemoryAuthStore,
    RECOVERY_CODE_PREFIX, RateLimitConfig, normalize_and_validate_username, solve_pow,
    spawn_inactive_account_cleanup, verify_pow,
};
use libreokey_server::config::{ServerConfig, TlsMode};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

struct TestHarness {
    addr: SocketAddr,
    store: Arc<InMemoryAuthStore>,
    auth: Arc<AuthService>,
    server_handle: tokio::task::JoinHandle<()>,
}

impl TestHarness {
    async fn spawn(config: ServerConfig) -> Self {
        let store = Arc::new(InMemoryAuthStore::new());
        let rate_limits =
            RateLimitConfig::from_register_per_hour(config.auth.register_rate_limit_per_hour);
        let auth = Arc::new(AuthService::with_options(
            Arc::clone(&store) as Arc<dyn AuthStore>,
            config.auth.clone(),
            Argon2Config::fast_for_tests(),
            rate_limits,
        ));
        let state = AppState::with_auth(
            Arc::new(config),
            Arc::new(StaticDatabaseProbe(DatabaseStatus::Connected)),
            Arc::clone(&auth),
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
            store,
            auth,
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

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_ws(url: &str, forwarded_for: Option<&str>) -> WsStream {
    let mut request = url.into_client_request().expect("valid ws request");
    if let Some(ip) = forwarded_for {
        request.headers_mut().insert(
            "x-forwarded-for",
            ip.parse().expect("valid x-forwarded-for header"),
        );
    }
    let (ws, _) = connect_async(request)
        .await
        .expect("WebSocket client should connect to /ws");
    ws
}

async fn send_and_recv(
    ws: &mut WsStream,
    request_id: u64,
    message: impl Into<ClientMessage>,
) -> ServerEnvelope {
    let env = ClientEnvelope::with_request_id(RequestId(request_id), message);
    ws.send(Message::Text(env.to_json().unwrap().into()))
        .await
        .expect("sending client frame should succeed");

    let text = match ws.next().await.expect("socket should yield frame").unwrap() {
        Message::Text(text) => text,
        other => panic!("expected text frame, got {other:?}"),
    };
    let reply = ServerEnvelope::from_json(&text).expect("reply must decode as ServerEnvelope");
    assert_eq!(reply.request_id, Some(RequestId(request_id)));
    reply
}

#[tokio::test]
async fn full_auth_lifecycle_register_login_resume_and_one_time_recovery_over_ws() {
    let mut config = ServerConfig::default();
    config.auth.pow_difficulty = 8;
    config.auth.register_rate_limit_per_hour = 20;
    let harness = TestHarness::spawn(config).await;

    let mut ws = connect_ws(&harness.ws_url(), None).await;

    // 1. Handshake advertises PoW difficulty and inactivity TTL.
    let hello_reply = send_and_recv(
        &mut ws,
        1,
        Hello {
            client_platform: ClientPlatform::Linux,
            client_version: "0.1.0".to_owned(),
            locale: "tr-TR".to_owned(),
            device_fingerprint: "device-fp-alpha".to_owned(),
        },
    )
    .await;
    let pow_difficulty = match hello_reply.message {
        ServerMessage::ServerHello(sh) => {
            assert_eq!(sh.pow_difficulty, 8);
            assert_eq!(sh.inactive_account_ttl_days, 180);
            sh.pow_difficulty
        }
        other => panic!("expected ServerHello, got {other:?}"),
    };

    // 2. RegisterAccount with solved PoW returns RegisteredAccount + one-time recovery code.
    let nonce = solve_pow("OkeyUstasi", pow_difficulty);
    let reg_reply = send_and_recv(
        &mut ws,
        2,
        RegisterAccount {
            username: "  OkeyUstasi  ".to_owned(),
            password: "InitialPassword!1".to_owned(),
            pow_nonce: nonce,
            device_fingerprint: "device-fp-alpha".to_owned(),
        },
    )
    .await;

    let registered = match reg_reply.message {
        ServerMessage::RegisteredAccount(reg) => reg,
        other => panic!("expected RegisteredAccount, got {other:?}"),
    };
    assert_eq!(registered.username, "OkeyUstasi");
    assert!(registered.recovery_code.starts_with(RECOVERY_CODE_PREFIX));

    // Verify secrets are strictly hashed at rest (never plaintext in store).
    let stored = harness
        .store
        .find_account_by_username("okeyustasi")
        .await
        .unwrap()
        .expect("registered account must exist in store");
    assert!(stored.password_hash.starts_with("$argon2id$"));
    assert!(stored.recovery_code_hash.starts_with("$argon2id$"));
    assert_ne!(stored.password_hash, "InitialPassword!1");
    assert_ne!(stored.recovery_code_hash, registered.recovery_code);

    // 3. LoginAccount on a fresh WebSocket (case-insensitive username, wrong password fails, valid succeeds).
    let mut ws_login = connect_ws(&harness.ws_url(), None).await;
    let bad_login = send_and_recv(
        &mut ws_login,
        10,
        LoginAccount {
            username: "okeyustasi".to_owned(),
            password: "WrongPassword!9".to_owned(),
            device_fingerprint: "device-fp-alpha".to_owned(),
        },
    )
    .await;
    match bad_login.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::InvalidCredentials),
        other => panic!("expected InvalidCredentials, got {other:?}"),
    }

    let ok_login = send_and_recv(
        &mut ws_login,
        11,
        LoginAccount {
            username: "OKEYUSTASI".to_owned(),
            password: "InitialPassword!1".to_owned(),
            device_fingerprint: "device-fp-alpha".to_owned(),
        },
    )
    .await;
    let login_auth = match ok_login.message {
        ServerMessage::Authenticated(auth) => auth,
        other => panic!("expected Authenticated, got {other:?}"),
    };
    assert_eq!(login_auth.account_id, registered.account_id);
    assert_eq!(login_auth.username, "OkeyUstasi");

    // 4. ResumeSession succeeds with matching device fingerprint and rejects wrong fingerprint.
    let mut ws_resume = connect_ws(&harness.ws_url(), None).await;
    let wrong_fp = send_and_recv(
        &mut ws_resume,
        20,
        ResumeSession {
            session_token: login_auth.session_token.clone(),
            device_fingerprint: "stolen-device-fp".to_owned(),
        },
    )
    .await;
    match wrong_fp.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::SessionExpired);
            assert_eq!(
                err.details.get("reason").map(String::as_str),
                Some("device_fingerprint_mismatch")
            );
        }
        other => panic!("expected SessionExpired on wrong device fingerprint, got {other:?}"),
    }

    let ok_resume = send_and_recv(
        &mut ws_resume,
        21,
        ResumeSession {
            session_token: login_auth.session_token.clone(),
            device_fingerprint: "device-fp-alpha".to_owned(),
        },
    )
    .await;
    match ok_resume.message {
        ServerMessage::Authenticated(auth) => {
            assert_eq!(auth.account_id, registered.account_id);
            assert_eq!(auth.username, "OkeyUstasi");
        }
        other => panic!("expected Authenticated on ResumeSession, got {other:?}"),
    }

    // 5. RecoverAccount: invalid code fails; valid code resets password, rotates recovery code,
    // revokes old sessions, and makes the old recovery code unusable forever.
    let mut ws_recover = connect_ws(&harness.ws_url(), None).await;
    let bad_recover = send_and_recv(
        &mut ws_recover,
        30,
        RecoverAccount {
            username: "OkeyUstasi".to_owned(),
            recovery_code: "LOKY-AAAA-BBBB-CCCC".to_owned(),
            new_password: "ReplacedPassword!2".to_owned(),
            device_fingerprint: "device-fp-beta".to_owned(),
        },
    )
    .await;
    match bad_recover.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRecoveryCode),
        other => panic!("expected InvalidRecoveryCode, got {other:?}"),
    }

    // Use lowercase + padded whitespace to verify recovery code normalization.
    let ok_recover = send_and_recv(
        &mut ws_recover,
        31,
        RecoverAccount {
            username: "okeyustasi".to_owned(),
            recovery_code: format!("  {}  ", registered.recovery_code.to_ascii_lowercase()),
            new_password: "ReplacedPassword!2".to_owned(),
            device_fingerprint: "device-fp-beta".to_owned(),
        },
    )
    .await;
    let recovered = match ok_recover.message {
        ServerMessage::RegisteredAccount(reg) => reg,
        other => panic!("expected RegisteredAccount with rotated recovery code, got {other:?}"),
    };
    assert_eq!(recovered.account_id, registered.account_id);
    assert_ne!(recovered.recovery_code, registered.recovery_code);
    assert_ne!(recovered.session_token, login_auth.session_token);

    // Reusing the old recovery code MUST fail with InvalidRecoveryCode.
    let reuse_old_code = send_and_recv(
        &mut ws_recover,
        32,
        RecoverAccount {
            username: "OkeyUstasi".to_owned(),
            recovery_code: registered.recovery_code.clone(),
            new_password: "ThirdPassword!3".to_owned(),
            device_fingerprint: "device-fp-beta".to_owned(),
        },
    )
    .await;
    match reuse_old_code.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRecoveryCode),
        other => panic!("reused recovery code must fail with InvalidRecoveryCode, got {other:?}"),
    }

    // Old session token issued before recovery MUST now be revoked.
    let revoked_resume = send_and_recv(
        &mut ws_resume,
        33,
        ResumeSession {
            session_token: login_auth.session_token.clone(),
            device_fingerprint: "device-fp-alpha".to_owned(),
        },
    )
    .await;
    match revoked_resume.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::SessionExpired),
        other => panic!("revoked session must fail with SessionExpired, got {other:?}"),
    }

    // Old password fails; new password succeeds.
    let old_pw_login = send_and_recv(
        &mut ws_login,
        34,
        LoginAccount {
            username: "OkeyUstasi".to_owned(),
            password: "InitialPassword!1".to_owned(),
            device_fingerprint: "device-fp-beta".to_owned(),
        },
    )
    .await;
    match old_pw_login.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::InvalidCredentials),
        other => panic!("old password must fail after recovery, got {other:?}"),
    }

    let new_pw_login = send_and_recv(
        &mut ws_login,
        35,
        LoginAccount {
            username: "OkeyUstasi".to_owned(),
            password: "ReplacedPassword!2".to_owned(),
            device_fingerprint: "device-fp-beta".to_owned(),
        },
    )
    .await;
    match new_pw_login.message {
        ServerMessage::Authenticated(auth) => {
            assert_eq!(auth.account_id, registered.account_id);
        }
        other => panic!("new password must succeed after recovery, got {other:?}"),
    }

    ws.close(None).await.unwrap();
    ws_login.close(None).await.unwrap();
    ws_resume.close(None).await.unwrap();
    ws_recover.close(None).await.unwrap();
}

#[tokio::test]
async fn taken_username_returns_available_suggestions_that_immediately_register() {
    let mut config = ServerConfig::default();
    config.auth.pow_difficulty = 8;
    config.auth.register_rate_limit_per_hour = 20;
    let harness = TestHarness::spawn(config).await;

    let mut ws = connect_ws(&harness.ws_url(), None).await;

    // Register initial username and one of the top candidate suffixes so suggestions must skip both.
    for (req_id, name) in [(1, "Deniz"), (2, "Deniz_101")] {
        let reply = send_and_recv(
            &mut ws,
            req_id,
            RegisterAccount {
                username: name.to_owned(),
                password: "StrongPassword!1".to_owned(),
                pow_nonce: solve_pow(name, 8),
                device_fingerprint: "fp-deniz".to_owned(),
            },
        )
        .await;
        assert!(matches!(reply.message, ServerMessage::RegisteredAccount(_)));
    }

    // Attempt case-insensitive conflict ("DENIZ").
    let conflict = send_and_recv(
        &mut ws,
        3,
        RegisterAccount {
            username: "DENIZ".to_owned(),
            password: "StrongPassword!2".to_owned(),
            pow_nonce: solve_pow("DENIZ", 8),
            device_fingerprint: "fp-other".to_owned(),
        },
    )
    .await;

    let suggestions = match conflict.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::UsernameTaken);
            assert_eq!(err.suggestions.len(), DEFAULT_SUGGESTION_COUNT);
            err.suggestions
        }
        other => panic!("expected UsernameTaken error with suggestions, got {other:?}"),
    };

    for suggestion in &suggestions {
        let validated = normalize_and_validate_username(suggestion)
            .expect("every suggested username must be valid");
        assert_ne!(validated.normalized, "deniz");
        assert_ne!(validated.normalized, "deniz_101");
        assert!(
            !harness
                .store
                .is_username_taken(&validated.normalized)
                .await
                .unwrap()
        );
    }

    // Registering with the first suggested username must immediately succeed.
    let chosen = suggestions[0].clone();
    let accepted = send_and_recv(
        &mut ws,
        4,
        RegisterAccount {
            username: chosen.clone(),
            password: "StrongPassword!2".to_owned(),
            pow_nonce: solve_pow(&chosen, 8),
            device_fingerprint: "fp-other".to_owned(),
        },
    )
    .await;
    match accepted.message {
        ServerMessage::RegisteredAccount(reg) => assert_eq!(reg.username, chosen),
        other => panic!("expected suggested username registration to succeed, got {other:?}"),
    }

    ws.close(None).await.unwrap();
}

#[tokio::test]
async fn registration_enforces_proof_of_work_and_per_ip_rate_limits_over_ws() {
    let mut config = ServerConfig::default();
    config.tls.mode = TlsMode::ReverseProxy;
    config.auth.pow_difficulty = 10;
    config.auth.register_rate_limit_per_hour = 2;
    let harness = TestHarness::spawn(config).await;

    let mut client_a = connect_ws(&harness.ws_url(), Some("198.51.100.10")).await;

    // 1. Invalid PoW is rejected with ProofOfWorkInvalid before touching DB.
    let bad_nonce = (0..10_000_u64)
        .find(|&n| !verify_pow("powfail", n, 10))
        .expect("should find invalid nonce");
    let pow_err = send_and_recv(
        &mut client_a,
        1,
        RegisterAccount {
            username: "PowFail".to_owned(),
            password: "StrongPassword!1".to_owned(),
            pow_nonce: bad_nonce,
            device_fingerprint: "fp-a".to_owned(),
        },
    )
    .await;
    match pow_err.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::ProofOfWorkInvalid);
            assert_eq!(
                err.details.get("required_difficulty").map(String::as_str),
                Some("10")
            );
        }
        other => panic!("expected ProofOfWorkInvalid, got {other:?}"),
    }
    assert_eq!(harness.store.account_count(), 0);

    // 2. Second attempt with valid PoW succeeds (uses 2nd of 2 hourly slots for client A).
    let valid_ok = send_and_recv(
        &mut client_a,
        2,
        RegisterAccount {
            username: "PowPass".to_owned(),
            password: "StrongPassword!1".to_owned(),
            pow_nonce: solve_pow("PowPass", 10),
            device_fingerprint: "fp-a".to_owned(),
        },
    )
    .await;
    assert!(matches!(
        valid_ok.message,
        ServerMessage::RegisteredAccount(_)
    ));

    // 3. Third attempt from client A exceeds per-IP hourly limit -> RateLimited with retry_after_ms > 0.
    let limited = send_and_recv(
        &mut client_a,
        3,
        RegisterAccount {
            username: "ThirdTry".to_owned(),
            password: "StrongPassword!1".to_owned(),
            pow_nonce: solve_pow("ThirdTry", 10),
            device_fingerprint: "fp-a".to_owned(),
        },
    )
    .await;
    match limited.message {
        ServerMessage::Error(err) => {
            assert_eq!(err.code, ErrorCode::RateLimited);
            assert!(
                err.retry_after_ms.is_some_and(|ms| ms > 0),
                "RateLimited payload must include positive retry_after_ms"
            );
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // 4. Distinct client IP (client B via reverse proxy) has an independent rate-limit bucket.
    let mut client_b = connect_ws(&harness.ws_url(), Some("198.51.100.20")).await;
    let client_b_ok = send_and_recv(
        &mut client_b,
        1,
        RegisterAccount {
            username: "OtherClient".to_owned(),
            password: "StrongPassword!1".to_owned(),
            pow_nonce: solve_pow("OtherClient", 10),
            device_fingerprint: "fp-b".to_owned(),
        },
    )
    .await;
    assert!(matches!(
        client_b_ok.message,
        ServerMessage::RegisteredAccount(_)
    ));

    client_a.close(None).await.unwrap();
    client_b.close(None).await.unwrap();
}

#[tokio::test]
async fn inactive_account_cleanup_purges_dormant_accounts_and_preserves_active_ones_over_ws() {
    let mut config = ServerConfig::default();
    config.auth.pow_difficulty = 0;
    config.auth.inactive_account_ttl_days = 180;
    config.auth.register_rate_limit_per_hour = 20;
    let harness = TestHarness::spawn(config).await;

    let mut ws = connect_ws(&harness.ws_url(), None).await;

    let dormant_reg = match send_and_recv(
        &mut ws,
        1,
        RegisterAccount {
            username: "OldAccount".to_owned(),
            password: "StrongPassword!1".to_owned(),
            pow_nonce: 0,
            device_fingerprint: "fp-old".to_owned(),
        },
    )
    .await
    .message
    {
        ServerMessage::RegisteredAccount(reg) => reg,
        other => panic!("expected RegisteredAccount, got {other:?}"),
    };

    let active_reg = match send_and_recv(
        &mut ws,
        2,
        RegisterAccount {
            username: "FreshAccount".to_owned(),
            password: "StrongPassword!2".to_owned(),
            pow_nonce: 0,
            device_fingerprint: "fp-fresh".to_owned(),
        },
    )
    .await
    .message
    {
        ServerMessage::RegisteredAccount(reg) => reg,
        other => panic!("expected RegisteredAccount, got {other:?}"),
    };

    let dormant_uuid = Uuid::parse_str(dormant_reg.account_id.as_str()).unwrap();
    let active_uuid = Uuid::parse_str(active_reg.account_id.as_str()).unwrap();
    harness
        .store
        .set_account_last_active_at(dormant_uuid, Utc::now() - ChronoDuration::days(181));
    harness
        .store
        .set_account_last_active_at(active_uuid, Utc::now() - ChronoDuration::days(10));

    // Spawn the real background cleanup worker and let its startup sweep purge dormant accounts.
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let worker = spawn_inactive_account_cleanup(
        Arc::clone(&harness.auth),
        Duration::from_millis(25),
        async move {
            let _ = shutdown_rx.await;
        },
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = shutdown_tx.send(());
    worker.await.expect("cleanup worker must shut down cleanly");

    // Dormant account session is purged and username can be re-registered.
    let dormant_resume = send_and_recv(
        &mut ws,
        3,
        ResumeSession {
            session_token: dormant_reg.session_token,
            device_fingerprint: "fp-old".to_owned(),
        },
    )
    .await;
    match dormant_resume.message {
        ServerMessage::Error(err) => assert_eq!(err.code, ErrorCode::SessionExpired),
        other => panic!("purged account session must return SessionExpired, got {other:?}"),
    }

    // Active account session continues working without interruption.
    let active_resume = send_and_recv(
        &mut ws,
        4,
        ResumeSession {
            session_token: active_reg.session_token,
            device_fingerprint: "fp-fresh".to_owned(),
        },
    )
    .await;
    match active_resume.message {
        ServerMessage::Authenticated(auth) => {
            assert_eq!(auth.account_id, active_reg.account_id);
            assert_eq!(auth.username, "FreshAccount");
        }
        other => panic!("active account must remain resumable, got {other:?}"),
    }

    // Freed username from the purged account can now be registered again.
    let reregister = send_and_recv(
        &mut ws,
        5,
        RegisterAccount {
            username: "OldAccount".to_owned(),
            password: "BrandNewPassword!9".to_owned(),
            pow_nonce: 0,
            device_fingerprint: "fp-reclaimed".to_owned(),
        },
    )
    .await;
    assert!(matches!(
        reregister.message,
        ServerMessage::RegisteredAccount(_)
    ));

    ws.close(None).await.unwrap();
}
