//! Authoritative Rust game server library for LibreOkey.
//!
//! This crate is structured cleanly into reusable modules so every subsystem can be tested
//! in isolation without requiring a running PostgreSQL instance:
//! - [`config`]: Official and community self-hosting TOML + `LIBREOKEY_*` configuration and validation
//! - [`db`]: PostgreSQL connection pool and embedded SQLx migrations (`./migrations`)
//! - [`app`]: Shared [`app::AppState`], health/readiness probes, and Axum HTTP/WebSocket router
//! - [`ws`]: Authoritative WebSocket session handler speaking `libreokey-protocol` JSON envelopes
//! - [`tls`]: Direct `rustls` TLS termination, reverse-proxy TCP listener, and graceful shutdown

pub mod app;
pub mod config;
pub mod db;
pub mod tls;
pub mod ws;
