# Multi-stage build for the LibreOkey authoritative Rust server.
FROM rust:1-bookworm AS builder

WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY .cargo .cargo
COPY Cargo.toml ./
COPY migrations ./migrations
COPY src ./src

RUN cargo build --release --locked 2>/dev/null || cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home libreokey

COPY --from=builder /build/target/release/libreokey-server /usr/local/bin/libreokey-server
COPY config.example.toml /etc/libreokey/config.example.toml

USER libreokey
EXPOSE 8443

ENTRYPOINT ["/usr/local/bin/libreokey-server"]
