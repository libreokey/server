//! Authoritative WebSocket session handler speaking `libreokey-protocol` JSON envelopes.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket};
use libreokey_achievements::RarestBadgeSelection;
use libreokey_protocol::{
    AccountId, ClientEnvelope, ClientMessage, ErrorCode, HeartbeatPong, ProtocolError,
    ProtocolErrorPayload, ServerEnvelope, ServerHello, ServerMessage, decode_json,
};
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};
use uuid::Uuid;

use crate::app::{AppState, ConnectionGuard};
use crate::auth::hash_device_fingerprint;
use crate::match_engine::{ConnectionId, MatchManager, PlayerIdentity, SeatSender};

/// Current semantic server version reported in [`ServerHello`] and `/healthz`.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Authenticated account identity bound to a live WebSocket connection.
#[derive(Debug, Clone)]
struct AuthenticatedSession {
    account_id: AccountId,
    account_uuid: Uuid,
    username: String,
    device_fingerprint_hash: Option<String>,
}

impl AuthenticatedSession {
    fn player_identity(
        &self,
        rarest_badge: Option<RarestBadgeSelection>,
        client_ip: IpAddr,
    ) -> PlayerIdentity {
        PlayerIdentity {
            account_id: self.account_id.clone(),
            username: self.username.clone(),
            rarest_badge,
            client_ip: Some(client_ip),
            device_fingerprint_hash: self.device_fingerprint_hash.clone(),
        }
    }
}

/// Per-connection handshake and authentication state for a WebSocket client.
#[derive(Debug)]
struct SessionContext {
    conn_id: ConnectionId,
    client_ip: IpAddr,
    handshake_completed: bool,
    client_version: Option<String>,
    locale: Option<String>,
    authenticated: Option<AuthenticatedSession>,
}

impl SessionContext {
    fn new(conn_id: ConnectionId, client_ip: IpAddr) -> Self {
        Self {
            conn_id,
            client_ip,
            handshake_completed: false,
            client_version: None,
            locale: None,
            authenticated: None,
        }
    }

    fn set_authenticated(
        &mut self,
        account_id: AccountId,
        username: String,
        device_fingerprint_hash: Option<String>,
    ) -> Option<Uuid> {
        if let Ok(account_uuid) = Uuid::parse_str(account_id.as_str()) {
            self.authenticated = Some(AuthenticatedSession {
                account_id,
                account_uuid,
                username,
                device_fingerprint_hash,
            });
            Some(account_uuid)
        } else {
            None
        }
    }
}

/// RAII guard notifying [`MatchManager`] when this WebSocket session drops or closes, ensuring
/// disconnect grace timers start reliably even on abrupt task cancellation.
struct DisconnectGuard {
    matches: MatchManager,
    conn_id: ConnectionId,
    account_id: Option<AccountId>,
}

impl DisconnectGuard {
    fn new(matches: MatchManager, conn_id: ConnectionId) -> Self {
        Self {
            matches,
            conn_id,
            account_id: None,
        }
    }

    fn bind_account(&mut self, account_id: AccountId, sender: SeatSender) {
        if let Some(prev) = self.account_id.replace(account_id.clone())
            && prev != account_id
        {
            self.matches.unregister_live_connection(&prev, self.conn_id);
            self.matches.on_player_disconnected(&prev, self.conn_id);
        }
        self.matches
            .register_live_connection(account_id, self.conn_id, sender);
    }
}

impl Drop for DisconnectGuard {
    fn drop(&mut self) {
        if let Some(account_id) = self.account_id.take() {
            self.matches
                .unregister_live_connection(&account_id, self.conn_id);
            self.matches
                .on_player_disconnected(&account_id, self.conn_id);
        }
    }
}

/// Runs the authoritative WebSocket message loop for a single connected client.
///
/// Holds `guard` for the full lifetime of the connection so active connection metrics
/// decrement automatically when the socket closes or errors, and uses a unique [`ConnectionId`]
/// so a stale dropped socket never disconnects a newer reconnected socket for the same account.
pub async fn handle_socket(
    mut socket: WebSocket,
    state: AppState,
    client_ip: IpAddr,
    _guard: ConnectionGuard,
) {
    let conn_id = state.matches().allocate_connection_id();
    let mut ctx = SessionContext::new(conn_id, client_ip);
    let mut disconnect_guard = DisconnectGuard::new(state.matches().clone(), conn_id);
    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<ServerEnvelope>();

    debug!(
        conn_id = conn_id.0,
        active_connections = state.active_connections(),
        client_ip = %client_ip,
        "accepted WebSocket session"
    );

    loop {
        tokio::select! {
            biased;
            maybe_outbound = outbound_rx.recv() => {
                match maybe_outbound {
                    Some(envelope) => {
                        if send_envelope(&mut socket, &envelope).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            maybe_frame = socket.recv() => {
                let Some(frame) = maybe_frame else {
                    break;
                };
                match frame {
                    Ok(Message::Text(text)) => {
                        handle_text_frame(
                            &text,
                            &state,
                            &mut ctx,
                            &mut disconnect_guard,
                            &outbound_tx,
                        )
                        .await;
                    }
                    Ok(Message::Binary(_)) => {
                        let response = ServerEnvelope::new(ServerMessage::Error(
                            ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                                .with_detail("expected_frame", "utf8_json_text"),
                        ));
                        let _ = outbound_tx.send(response);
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
                        debug!(conn_id = conn_id.0, "client closed WebSocket session");
                        break;
                    }
                    Err(err) => {
                        debug!(
                            conn_id = conn_id.0,
                            error = %err,
                            "WebSocket receive error; closing session"
                        );
                        break;
                    }
                }
            }
        }
    }

    drop(disconnect_guard);

    debug!(
        conn_id = conn_id.0,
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

/// Decodes a single UTF-8 JSON protocol frame and queues the authoritative [`ServerEnvelope`]
/// response (and any multi-seat fan-out) onto outbound WebSocket channels.
async fn handle_text_frame(
    raw: &str,
    state: &AppState,
    ctx: &mut SessionContext,
    disconnect_guard: &mut DisconnectGuard,
    outbound_tx: &SeatSender,
) {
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
            let _ = outbound_tx.send(ServerEnvelope::new(ServerMessage::Error(payload)));
            return;
        }
        Err(err) => {
            debug!(error = %err, "rejected malformed client frame");
            let _ = outbound_tx.send(ServerEnvelope::new(ServerMessage::Error(
                ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage),
            )));
            return;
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
            let _ = outbound_tx.send(ServerEnvelope::reply(request_id, reply));
        }
        ClientMessage::HeartbeatPing(ping) => {
            let pong = HeartbeatPong {
                client_time_ms: ping.client_time_ms,
                server_time_ms: current_unix_time_ms(),
            };
            let _ = outbound_tx.send(ServerEnvelope::reply(request_id, pong));
        }
        ClientMessage::RegisterAccount(req) => {
            let device_fp_hash = Some(hash_device_fingerprint(req.device_fingerprint.trim()));
            let reply = match state.auth().register_account(req, ctx.client_ip).await {
                Ok(registered) => {
                    if let Some(account_uuid) = ctx.set_authenticated(
                        registered.account_id.clone(),
                        registered.username.clone(),
                        device_fp_hash,
                    ) {
                        state.achievements().touch_active_account(account_uuid);
                    }
                    disconnect_guard
                        .bind_account(registered.account_id.clone(), outbound_tx.clone());
                    ServerEnvelope::reply(request_id, registered)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            };
            let _ = outbound_tx.send(reply);
        }
        ClientMessage::LoginAccount(req) => {
            let device_fp_hash = Some(hash_device_fingerprint(req.device_fingerprint.trim()));
            let reply = match state.auth().login_account(req, ctx.client_ip).await {
                Ok(mut authenticated) => {
                    if let Some(account_uuid) = ctx.set_authenticated(
                        authenticated.account_id.clone(),
                        authenticated.username.clone(),
                        device_fp_hash,
                    ) {
                        state.achievements().touch_active_account(account_uuid);
                        authenticated.rarest_badge = fetch_rarest_badge(state, account_uuid).await;
                    }
                    disconnect_guard
                        .bind_account(authenticated.account_id.clone(), outbound_tx.clone());
                    ServerEnvelope::reply(request_id, authenticated)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            };
            let _ = outbound_tx.send(reply);
        }
        ClientMessage::RecoverAccount(req) => {
            let device_fp_hash = Some(hash_device_fingerprint(req.device_fingerprint.trim()));
            let reply = match state.auth().recover_account(req, ctx.client_ip).await {
                Ok(registered) => {
                    if let Some(account_uuid) = ctx.set_authenticated(
                        registered.account_id.clone(),
                        registered.username.clone(),
                        device_fp_hash,
                    ) {
                        state.achievements().touch_active_account(account_uuid);
                    }
                    disconnect_guard
                        .bind_account(registered.account_id.clone(), outbound_tx.clone());
                    ServerEnvelope::reply(request_id, registered)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            };
            let _ = outbound_tx.send(reply);
        }
        ClientMessage::ResumeSession(req) => {
            let device_fp_hash = Some(hash_device_fingerprint(req.device_fingerprint.trim()));
            let reply = match state.auth().resume_session(req, ctx.client_ip).await {
                Ok(mut authenticated) => {
                    if let Some(account_uuid) = ctx.set_authenticated(
                        authenticated.account_id.clone(),
                        authenticated.username.clone(),
                        device_fp_hash,
                    ) {
                        state.achievements().touch_active_account(account_uuid);
                        authenticated.rarest_badge = fetch_rarest_badge(state, account_uuid).await;
                    }
                    disconnect_guard
                        .bind_account(authenticated.account_id.clone(), outbound_tx.clone());
                    ServerEnvelope::reply(request_id, authenticated)
                }
                Err(payload) => ServerEnvelope::reply(request_id, *payload),
            };
            let _ = outbound_tx.send(reply);
        }
        ClientMessage::ListTables(req) => {
            let Some(_session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            state
                .matches()
                .list_tables(outbound_tx.clone(), req, request_id);
        }
        ClientMessage::CreateTable(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            let rarest_badge = fetch_rarest_badge(state, session.account_uuid).await;
            state.matches().create_table(
                session.player_identity(rarest_badge, ctx.client_ip),
                ctx.conn_id,
                outbound_tx.clone(),
                req,
                request_id,
            );
        }
        ClientMessage::JoinTable(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            let rarest_badge = fetch_rarest_badge(state, session.account_uuid).await;
            state.matches().join_table(
                session.player_identity(rarest_badge, ctx.client_ip),
                ctx.conn_id,
                outbound_tx.clone(),
                req,
                request_id,
            );
        }
        ClientMessage::JoinByRoomCode(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            let rarest_badge = fetch_rarest_badge(state, session.account_uuid).await;
            state.matches().join_by_room_code(
                session.player_identity(rarest_badge, ctx.client_ip),
                ctx.conn_id,
                outbound_tx.clone(),
                req,
                request_id,
            );
        }
        ClientMessage::LeaveTable(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            state
                .matches()
                .leave_table(&session.account_id, outbound_tx.clone(), req, request_id);
        }
        ClientMessage::StartTableMatch(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            state.matches().start_table_match(
                &session.account_id,
                outbound_tx.clone(),
                req,
                request_id,
            );
        }
        ClientMessage::SubmitAction(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            state
                .matches()
                .submit_action_async(
                    &session.account_id,
                    ctx.conn_id,
                    outbound_tx.clone(),
                    req,
                    request_id,
                )
                .await;
        }
        ClientMessage::ReconnectTable(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            let rarest_badge = fetch_rarest_badge(state, session.account_uuid).await;
            state.matches().reconnect_table_with_badge(
                &session.account_id,
                Some(rarest_badge),
                ctx.conn_id,
                outbound_tx.clone(),
                req,
                request_id,
            );
        }
        ClientMessage::SendQuickChat(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            state.matches().send_quick_chat(
                &session.account_id,
                outbound_tx.clone(),
                req,
                request_id,
            );
        }
        ClientMessage::SetSeatMute(req) => {
            let Some(session) = require_authenticated(ctx, state, request_id, outbound_tx).await
            else {
                return;
            };
            state.matches().set_seat_mute(
                &session.account_id,
                outbound_tx.clone(),
                req,
                request_id,
            );
        }
    }
}

async fn fetch_rarest_badge(state: &AppState, account_uuid: Uuid) -> Option<RarestBadgeSelection> {
    match state
        .achievements()
        .rarest_badge_for_account(account_uuid)
        .await
    {
        Ok(badge) => badge,
        Err(err) => {
            warn!(
                error = %err,
                account_id = %account_uuid,
                "failed computing rarest online achievement badge for account"
            );
            None
        }
    }
}

async fn require_authenticated(
    ctx: &SessionContext,
    state: &AppState,
    request_id: Option<libreokey_protocol::RequestId>,
    outbound_tx: &SeatSender,
) -> Option<AuthenticatedSession> {
    let Some(session) = ctx.authenticated.clone() else {
        let _ = outbound_tx.send(ServerEnvelope::reply(request_id, ErrorCode::Unauthorized));
        return None;
    };
    if let Err(err) = state.auth().touch_activity(session.account_uuid).await {
        warn!(
            error = %err,
            account_id = %session.account_uuid,
            "failed updating account activity timestamp"
        );
    }
    state
        .achievements()
        .touch_active_account(session.account_uuid);
    Some(session)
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
