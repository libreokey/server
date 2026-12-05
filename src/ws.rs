//! Authoritative WebSocket session handler speaking `libreokey-protocol` JSON envelopes.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket};
use libreokey_protocol::{
    ClientEnvelope, ClientMessage, ErrorCode, HeartbeatPong, ProtocolError, ProtocolErrorPayload,
    ServerEnvelope, ServerHello, ServerMessage, decode_json,
};
use tracing::{debug, trace, warn};

use crate::app::{AppState, ConnectionGuard};
use crate::config::ServerConfig;

/// Current semantic server version reported in [`ServerHello`] and `/healthz`.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Per-connection handshake metadata recorded after a client sends [`ClientMessage::Hello`].
#[derive(Debug, Default)]
struct SessionContext {
    handshake_completed: bool,
    client_version: Option<String>,
    locale: Option<String>,
}

/// Runs the authoritative WebSocket message loop for a single connected client.
///
/// Holds `guard` for the full lifetime of the connection so active connection metrics
/// decrement automatically when the socket closes or errors.
pub async fn handle_socket(mut socket: WebSocket, state: AppState, _guard: ConnectionGuard) {
    let mut ctx = SessionContext::default();
    debug!(
        active_connections = state.active_connections(),
        "accepted WebSocket session"
    );

    while let Some(frame) = socket.recv().await {
        match frame {
            Ok(Message::Text(text)) => {
                let response = handle_text_frame(&text, state.config(), &mut ctx);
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
        handshake_completed = ctx.handshake_completed,
        client_version = ctx.client_version.as_deref().unwrap_or("unknown"),
        locale = ctx.locale.as_deref().unwrap_or("unknown"),
        "WebSocket session terminated"
    );
}

/// Decodes a single UTF-8 JSON protocol frame and builds the authoritative [`ServerEnvelope`] reply.
fn handle_text_frame(raw: &str, config: &ServerConfig, ctx: &mut SessionContext) -> ServerEnvelope {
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
        ClientMessage::RegisterAccount(_)
        | ClientMessage::LoginAccount(_)
        | ClientMessage::RecoverAccount(_)
        | ClientMessage::ResumeSession(_) => {
            let payload = ProtocolErrorPayload::from_code(ErrorCode::Unauthorized)
                .with_detail("reason", "authentication_service_pending");
            ServerEnvelope::reply(request_id, payload)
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
            ServerEnvelope::reply(request_id, ErrorCode::Unauthorized)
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
