//! End-to-end in-process HTTP and WebSocket integration tests for `libreokey-server`.
//!
//! All tests run without requiring an external PostgreSQL daemon by injecting
//! [`StaticDatabaseProbe`] into [`AppState`].

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use futures_util::{SinkExt, StreamExt};
use libreokey_core::VariantId;
use libreokey_protocol::{
    ClientEnvelope, ClientMessage, ClientPlatform, ErrorCode, HeartbeatPing, Hello, ListTables,
    PROTOCOL_VERSION, RequestId, ServerEnvelope, ServerMessage, TableBrowserFilter,
};
use libreokey_server::app::{
    AppState, DatabaseStatus, HealthResponse, ReadyResponse, StaticDatabaseProbe, build_router,
};
use libreokey_server::config::ServerConfig;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt;

async fn spawn_test_server(
    config: ServerConfig,
    db_status: DatabaseStatus,
) -> (SocketAddr, AppState, tokio::task::JoinHandle<()>) {
    let state = AppState::with_probe(Arc::new(config), Arc::new(StaticDatabaseProbe(db_status)));
    let router = build_router(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ephemeral loopback listener should bind");
    let addr = listener
        .local_addr()
        .expect("listener must have local addr");

    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("test server should serve cleanly");
    });

    (addr, state, handle)
}

#[tokio::test]
async fn healthz_and_readyz_reflect_config_and_database_status() {
    let mut config = ServerConfig::default();
    config.server.server_name = "LibreOkey Integration Test".to_owned();
    config.server.is_official = true;

    let state = AppState::with_probe(
        Arc::new(config.clone()),
        Arc::new(StaticDatabaseProbe(DatabaseStatus::Connected)),
    );
    let router = build_router(state);

    let health_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let body = to_bytes(health_resp.into_body(), usize::MAX).await.unwrap();
    let health: HealthResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.protocol_version, PROTOCOL_VERSION);
    assert_eq!(health.server_name, "LibreOkey Integration Test");
    assert!(health.is_official);
    assert_eq!(health.database, DatabaseStatus::Connected);

    let ready_resp = router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    let body = to_bytes(ready_resp.into_body(), usize::MAX).await.unwrap();
    let ready: ReadyResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ready.status, "ready");
    assert_eq!(ready.database, DatabaseStatus::Connected);

    let unavailable_router = build_router(AppState::with_probe(
        Arc::new(config),
        Arc::new(StaticDatabaseProbe(DatabaseStatus::Unavailable)),
    ));
    let unready_resp = unavailable_router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(unready_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let unready: ReadyResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(unready.status, "not_ready");
    assert_eq!(unready.database, DatabaseStatus::Unavailable);
}

#[tokio::test]
async fn websocket_handles_hello_heartbeat_errors_and_unauthorized_commands() {
    let mut config = ServerConfig::default();
    config.server.server_name = "LibreOkey Test Arena".to_owned();
    config.server.is_official = false;
    config.auth.pow_difficulty = 18;
    config.auth.inactive_account_ttl_days = 120;

    let (addr, state, server_handle) = spawn_test_server(config, DatabaseStatus::Connected).await;

    let ws_url = format!("ws://{addr}/ws");
    let (mut ws, _http_response) = connect_async(&ws_url)
        .await
        .expect("WebSocket client should connect to /ws");

    assert_eq!(state.active_connections(), 1);

    // 1. Handshake: ClientMessage::Hello -> ServerMessage::ServerHello
    let hello_env = ClientEnvelope::with_request_id(
        RequestId(1),
        Hello {
            client_platform: ClientPlatform::Linux,
            client_version: "0.1.0".to_owned(),
            locale: "tr-TR".to_owned(),
            device_fingerprint: "fp-test-001".to_owned(),
        },
    );
    ws.send(Message::Text(hello_env.to_json().unwrap().into()))
        .await
        .unwrap();

    let reply_text = match ws.next().await.unwrap().unwrap() {
        Message::Text(text) => text,
        other => panic!("expected text frame for ServerHello, got {other:?}"),
    };
    let reply = ServerEnvelope::from_json(&reply_text).unwrap();
    assert_eq!(reply.protocol_version, PROTOCOL_VERSION);
    assert_eq!(reply.request_id, Some(RequestId(1)));
    match reply.message {
        ServerMessage::ServerHello(sh) => {
            assert_eq!(sh.server_name, "LibreOkey Test Arena");
            assert!(!sh.is_official);
            assert_eq!(
                sh.supported_variants,
                vec![
                    VariantId::new(VariantId::CLASSIC).unwrap(),
                    VariantId::new(VariantId::OKEY_101).unwrap(),
                ]
            );
            assert_eq!(sh.pow_difficulty, 18);
            assert_eq!(sh.inactive_account_ttl_days, 120);
        }
        other => panic!("expected ServerHello, got {other:?}"),
    }

    // 2. HeartbeatPing -> HeartbeatPong
    let ping_env = ClientEnvelope::with_request_id(
        RequestId(2),
        HeartbeatPing {
            client_time_ms: 1_700_000_000_123,
        },
    );
    ws.send(Message::Text(ping_env.to_json().unwrap().into()))
        .await
        .unwrap();

    let pong_text = match ws.next().await.unwrap().unwrap() {
        Message::Text(text) => text,
        other => panic!("expected text frame for HeartbeatPong, got {other:?}"),
    };
    let pong_env = ServerEnvelope::from_json(&pong_text).unwrap();
    assert_eq!(pong_env.request_id, Some(RequestId(2)));
    match pong_env.message {
        ServerMessage::HeartbeatPong(pong) => {
            assert_eq!(pong.client_time_ms, 1_700_000_000_123);
            assert!(pong.server_time_ms > 0);
        }
        other => panic!("expected HeartbeatPong, got {other:?}"),
    }

    // 3. Unsupported protocol_version: 99 -> ErrorCode::UnsupportedProtocolVersion
    let bad_version_json = r#"{"protocol_version":99,"message":{"type":"heartbeat_ping","payload":{"client_time_ms":1}}}"#;
    ws.send(Message::Text(bad_version_json.into()))
        .await
        .unwrap();

    let err_text = match ws.next().await.unwrap().unwrap() {
        Message::Text(text) => text,
        other => panic!("expected text frame for version error, got {other:?}"),
    };
    let err_env = ServerEnvelope::from_json(&err_text).unwrap();
    match err_env.message {
        ServerMessage::Error(payload) => {
            assert_eq!(payload.code, ErrorCode::UnsupportedProtocolVersion);
            assert_eq!(
                payload.details.get("expected").map(String::as_str),
                Some("1")
            );
            assert_eq!(
                payload.details.get("received").map(String::as_str),
                Some("99")
            );
        }
        other => panic!("expected Error(UnsupportedProtocolVersion), got {other:?}"),
    }

    // 4. Malformed JSON -> ErrorCode::MalformedMessage
    ws.send(Message::Text("{not-valid-json".into()))
        .await
        .unwrap();

    let malformed_text = match ws.next().await.unwrap().unwrap() {
        Message::Text(text) => text,
        other => panic!("expected text frame for malformed error, got {other:?}"),
    };
    let malformed_env = ServerEnvelope::from_json(&malformed_text).unwrap();
    match malformed_env.message {
        ServerMessage::Error(payload) => {
            assert_eq!(payload.code, ErrorCode::MalformedMessage);
        }
        other => panic!("expected Error(MalformedMessage), got {other:?}"),
    }

    // 5. Unauthenticated lobby command -> ErrorCode::Unauthorized
    let list_env = ClientEnvelope::with_request_id(
        RequestId(5),
        ClientMessage::ListTables(ListTables {
            filter: TableBrowserFilter::default(),
        }),
    );
    ws.send(Message::Text(list_env.to_json().unwrap().into()))
        .await
        .unwrap();

    let unauth_text = match ws.next().await.unwrap().unwrap() {
        Message::Text(text) => text,
        other => panic!("expected text frame for unauthorized error, got {other:?}"),
    };
    let unauth_env = ServerEnvelope::from_json(&unauth_text).unwrap();
    assert_eq!(unauth_env.request_id, Some(RequestId(5)));
    match unauth_env.message {
        ServerMessage::Error(payload) => {
            assert_eq!(payload.code, ErrorCode::Unauthorized);
        }
        other => panic!("expected Error(Unauthorized), got {other:?}"),
    }

    ws.close(None).await.unwrap();
    server_handle.abort();
}

#[tokio::test]
async fn websocket_enforces_max_connections_capacity() {
    let mut config = ServerConfig::default();
    config.server.max_connections = 1;

    let (addr, state, server_handle) = spawn_test_server(config, DatabaseStatus::Connected).await;
    let ws_url = format!("ws://{addr}/ws");

    let (mut first_ws, _) = connect_async(&ws_url)
        .await
        .expect("first WebSocket connection should succeed");
    assert_eq!(state.active_connections(), 1);

    let second = connect_async(&ws_url).await;
    assert!(
        second.is_err(),
        "second WebSocket connection should be rejected with 503 when max_connections == 1"
    );

    first_ws.close(None).await.unwrap();
    server_handle.abort();
}
