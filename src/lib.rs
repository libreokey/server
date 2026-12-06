//! Authoritative Rust game server library for LibreOkey.
//!
//! This crate is structured cleanly into reusable modules so every subsystem can be tested
//! in isolation without requiring a running PostgreSQL instance:
//! - [`config`]: Official and community self-hosting TOML + `LIBREOKEY_*` configuration and validation
//! - [`db`]: PostgreSQL connection pool and embedded SQLx migrations (`./migrations`)
//! - [`auth`]: Email-less central account system, Argon2id credentials, PoW, per-IP rate limiting,
//!   username conflict suggestions, device-bound sessions, and inactive account cleanup
//! - [`achievements`]: Server-verified online achievement persistence, active-player unlock
//!   prevalence calculation, and rarest online achievement badge selection
//! - [`match_engine`]: Authoritative Klasik & 101 Okey match manager, public table browser,
//!   collision-checked `OKY-XXXX` friend tables, quick chat with cooldown/mute, CSPRNG tile
//!   dealing, zero-information-leakage `PlayerView`/event fan-out, turn timeouts, disconnect grace
//!   window, temporary server AI takeover, and seat reclaim
//! - [`app`]: Shared [`app::AppState`], health/readiness probes, and Axum HTTP/WebSocket router
//! - [`ws`]: Authoritative WebSocket session handler speaking `libreokey-protocol` JSON envelopes
//! - [`tls`]: Direct `rustls` TLS termination, reverse-proxy TCP listener, and graceful shutdown

pub mod achievements;
pub mod app;
pub mod auth;
pub mod config;
pub mod db;
pub mod match_engine;
pub mod tls;
pub mod ws;
