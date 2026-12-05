//! Authoritative WebSocket session handler speaking `libreokey-protocol` JSON envelopes.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket};
use libreokey_protocol::{
    AccountId, ClientEnvelope, ClientMessage, ErrorCode, HeartbeatPong, ProtocolError,
    ProtocolErrorPayload, ServerEnvelope, ServerHello, ServerMessage, decode_json,
};
use tracing::{debug, trace, warn};
use uuid::Uuid;

use crate::app::{AppState, ConnectionGuard};

/// Current semantic server version reported in [`ServerHello`] and `/healthz`.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Authenticated account identity bound to a live WebSocket connection.
#[derive(Debug, Clone)]
struct AuthenticatedSession {
    account_id: AccountId,
    account_uuid: Uuid,
    username: String,
}

/// Per-connection handshake and authentication state for a WebSocket client.
#[derive(Debug)]
struct SessionContext {
    client_ip: IpAddr,
    handshake_completed: bool,
    client_version: Option<String>,
    locale: Option<String>,
    authenticated: Option<AuthenticatedSession>,
}

impl SessionContext {
    fn new(client_ip: IpAddr) -> Self {
        Self {
            client_ip,
            handshake_completed: false,
            client_version: None,
            locale: None,
            authenticated: None,
        }
    }

    fn set_authenticated(&mut self, account_id: AccountId, username: String) {
        if let Ok(account_uuid) = Uuid::parse_str(account_id.as_str()) {
            self.authenticated = Some(AuthenticatedSession {
                account_id,
                account_uuid,
                username,
            });
        }
    }
}

/// Runs the authoritative WebSocket message loop for a single connected client.
///
/// Holds `guard` for the full lifetime of the connection so active connection metrics
/// decrement automatically when the socket closes or errors.
pub async fn handle_socket(
    mut socket: WebSocket,
    state: AppState,
    client_ip: IpAddr,
    _guard: ConnectionGuard,
) {
    let mut ctx = SessionContext::new(client_ip);
    debug!(
        active_connections = state.active_connections(),
        client_ip = %client_ip,
        "accepted WebSocket session"
    );

    while let Some(frame) = socket.recv().await {
        match frame {
            Ok(Message::Text(text)) => {
                let response = handle_text_frame(&text, &state, &mut ctx).await;
                if send_envelope(&mut socket, &response).await.is_err() {
                    break;
                }
            }
            Ok(Message::Binary(_)) => {
                let response = ServerEnvelope::new(ServerMessage::Error(
                    ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                        .with_detail("expected_frame", "utf8_json_text"),
                ));
                if send_envelope(&mut socket, &response).await.is_err() {
                    break;
                }
            }
            Ok(Message::Ping(payload)) => {
                if socket.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Ok(Message::Pong(_)) => {
                trace!("received WebSocket pong");
            }
            Ok(Message::Close(_)) => {
                debug!("client closed WebSocket session");
                break;
            }
            Err(err) => {
                debug!(error = %err, "WebSocket receive error; closing session");
                break;
            }
        }
    }

    debug!(
        client_ip = %ctx.client_ip,
        handshake_completed = ctx.handshake_completed,
        client_version = ctx.client_version.as_deref().unwrap_or("unknown"),
        locale = ctx.locale.as_deref().unwrap_or("unknown"),
        account_id = ctx
            .authenticated
            .as_ref()
            .map(|a| a.account_id.as_str())
            .unwrap_or("unauthenticated"),
        username = ctx
            .authenticated
            .as_ref()
            .map(|a| a.username.as_str())
            .unwrap_or("anonymous"),
        "WebSocket session terminated"
    );
}

/// Decodes a single UTF-8 JSON protocol frame and builds the authoritative [`ServerEnvelope`] reply.
async fn handle_text_frame(
    raw: &str,
    state: &AppState,
    ctx: &mut SessionContext,
) -> ServerEnvelope {
    let envelope = match decode_json::<ClientEnvelope>(raw) {
        Ok(env) => env,
        Err(ProtocolError::UnsupportedProtocolVersion { expected, received }) => {
            warn!(
                expected,
                received, "rejected unsupported client protocol version"
            );
            let payload = ProtocolErrorPayload::from_code(ErrorCode::UnsupportedProtocolVersion)
                .with_detail("expected", expected.to_string())
                .with_detail("received", received.to_string());
            return ServerEnvelope::new(ServerMessage::Error(payload));
        }
        Err(err) => {
            debug!(error = %err, "rejected malformed client frame");
            return ServerEnvelope::new(ServerMessage::Error(ProtocolErrorPayload::from_code(
                ErrorCode::MalformedMessage,
            )));
        }
    };

    let config = state.config();
    let request_id = envelope.request_id;

    match envelope.message {
        ClientMessage::Hello(hello) => {
            debug!(
                platform = ?hello.client_platform,
                client_version = %hello.client_version,
                locale = %hello.locale,
                "processed client Hello handshake"
            );
            ctx.handshake_completed = true;
            ctx.client_version = Some(hello.client_version);
            ctx.locale = Some(hello.locale);

            let reply = ServerHello {
                server_name: config.server.server_name.clone(),
                server_version: SERVER_VERSION.to_owned(),
                is_official: config.server.is_official,
                supported_variants: config.server.supported_variants.clone(),
                pow_difficulty: config.auth.pow_difficulty,
                inactive_account_ttl_days: config.inactive_account_ttl_days_u16(),
            };
            ServerEnvelope::reply(request_id, reply)
        }
        ClientMessage::HeartbeatPing(ping) => {
            let pong = HeartbeatPong {
                client_time_ms: ping.client_time_ms,
                server_time_ms: current_unix_time_ms(),
            };
            ServerEnvelope::reply(request_id, pong)
        }
        ClientMessage::RegisterAccount(req) => {
            match state.auth().register_account(req, ctx.client_ip).await {
                Ok(registered) => {
                    ctx.set_authenticated(
                        registered.account_id.clone(),
                        registered.username.clone(),
                    );
                    ServerEnvelope::reply(request_id, registered)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            }
        }
        ClientMessage::LoginAccount(req) => {
            match state.auth().login_account(req, ctx.client_ip).await {
                Ok(authenticated) => {
                    ctx.set_authenticated(
                        authenticated.account_id.clone(),
                        authenticated.username.clone(),
                    );
                    ServerEnvelope::reply(request_id, authenticated)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            }
        }
        ClientMessage::RecoverAccount(req) => {
            match state.auth().recover_account(req, ctx.client_ip).await {
                Ok(registered) => {
                    ctx.set_authenticated(
                        registered.account_id.clone(),
                        registered.username.clone(),
                    );
                    ServerEnvelope::reply(request_id, registered)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            }
        }
        ClientMessage::ResumeSession(req) => {
            match state.auth().resume_session(req, ctx.client_ip).await {
                Ok(authenticated) => {
                    ctx.set_authenticated(
                        authenticated.account_id.clone(),
                        authenticated.username.clone(),
                    );
                    ServerEnvelope::reply(request_id, authenticated)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            }
        }
        ClientMessage::ListTables(_)
        | ClientMessage::CreateTable(_)
        | ClientMessage::JoinTable(_)
        | ClientMessage::JoinByRoomCode(_)
        | ClientMessage::LeaveTable(_)
        | ClientMessage::StartTableMatch(_)
        | ClientMessage::SubmitAction(_)
        | ClientMessage::ReconnectTable(_)
        | ClientMessage::SendQuickChat(_)
        | ClientMessage::SetSeatMute(_) => {
            let Some(session) = ctx.authenticated.as_ref() else {
                return ServerEnvelope::reply(request_id, ErrorCode::Unauthorized);
            };
            if let Err(err) = state.auth().touch_activity(session.account_uuid).await {
                warn!(
                    error = %err,
                    account_id = %session.account_uuid,
                    "failed updating account activity timestamp"
                );
            }
            let payload = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound)
                .with_detail("reason", "lobby_service_pending");
            ServerEnvelope::reply(request_id, payload)
        }
    }
}

async fn send_envelope(socket: &mut WebSocket, envelope: &ServerEnvelope) -> Result<(), ()> {
    let encoded = match envelope.to_json() {
        Ok(json) => json,
        Err(err) => {
            warn!(error = %err, "failed to encode ServerEnvelope to JSON");
            return Err(());
        }
    };
    socket
        .send(Message::Text(encoded.into()))
        .await
        .map_err(|_| ())
}

fn current_unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
