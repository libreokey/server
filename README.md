# libreokey/server

Authoritative Rust multiplayer game server, PostgreSQL persistence, ranked matchmaking, and self-hosting distribution for LibreOkey.

## Architecture

- **`src/config.rs`**: Strongly typed `ServerConfig` loaded from TOML (`--config` / `LIBREOKEY_CONFIG`) with `LIBREOKEY_*` and `DATABASE_URL` environment overrides and strict validation.
- **`src/db.rs` & `migrations/`**: PostgreSQL connection pooling via SQLx with compile-time embedded migrations (`0001_initial_schema.sql`) covering accounts, sessions, tables, matches, participants, server-verified achievements, and ranked ratings.
- **`src/app.rs` & `src/ws.rs`**: Axum HTTP/WebSocket router exposing `GET /healthz`, `GET /readyz`, and `GET /ws` speaking `libreokey-protocol` versioned JSON envelopes.
- **`src/tls.rs`**: Direct TLS termination with `rustls` PEM credentials (`mode = "rustls"`) or reverse-proxy TCP listening (`mode = "reverse_proxy"`) with graceful `SIGINT`/`SIGTERM` shutdown.

## Quick Start (Community Self-Hosting with Docker Compose)

1. Copy the environment template and set a strong PostgreSQL password:

   ```bash
   cp .env.example .env
   # Edit POSTGRES_PASSWORD and LIBREOKEY_DATABASE_URL in .env
   ```

2. Start PostgreSQL 17 and the authoritative LibreOkey server:

   ```bash
   docker compose -f docker-compose.selfhost.yml up -d --build
   ```

3. Verify liveness and database readiness:

   ```bash
   curl http://127.0.0.1:8443/healthz
   curl http://127.0.0.1:8443/readyz
   ```

4. Place a TLS-terminating reverse proxy (Caddy, Nginx, or Traefik) in front of `127.0.0.1:8443` with WebSocket upgrade forwarding on `/ws`, **or** switch to direct TLS termination by setting:

   ```toml
   [tls]
   mode = "rustls"
   cert_path = "/etc/libreokey/tls/fullchain.pem"
   key_path = "/etc/libreokey/tls/privkey.pem"
   ```

## Running Locally from Source

1. Copy [`config.example.toml`](config.example.toml) to `config.toml` and point `[database].url` at your PostgreSQL instance.
2. Run the server (embedded SQLx migrations execute automatically on startup when `run_migrations_on_startup = true`):

   ```bash
   cargo run -- --config config.toml
   ```

## Development & Verification

All unit and in-process HTTP/WebSocket integration tests run without requiring a local PostgreSQL daemon:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test
```

## License

Licensed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`). See [`LICENSE`](LICENSE) for the full license text.
