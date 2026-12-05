//! TLS termination (`rustls`), reverse-proxy TCP listener, and graceful shutdown handling.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::Router;
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing::info;

use crate::config::{ConfigError, ServerConfig, TlsMode};

/// Errors produced while loading TLS credentials or serving HTTP/WebSocket traffic.
#[derive(Debug, Error)]
pub enum TlsError {
    /// Server configuration contained an invalid bind address or missing TLS paths.
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
    /// Configured PEM certificate or private key file could not be read or parsed.
    #[error("failed to load rustls PEM files (cert: '{cert}', key: '{key}'): {source}")]
    LoadPem {
        /// Configured certificate chain path.
        cert: PathBuf,
        /// Configured private key path.
        key: PathBuf,
        /// Underlying I/O or rustls parsing error.
        #[source]
        source: std::io::Error,
    },
    /// Underlying TCP listener or HTTP/TLS server runtime failure.
    #[error("server listener failed: {0}")]
    Serve(#[from] std::io::Error),
}

/// Installs the `aws-lc-rs` crypto provider for `rustls` if no process-wide provider is set yet.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Loads a PEM certificate chain and private key into an `axum-server` [`RustlsConfig`].
pub async fn load_rustls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<RustlsConfig, TlsError> {
    ensure_crypto_provider();
    RustlsConfig::from_pem_file(cert_path, key_path)
        .await
        .map_err(|source| TlsError::LoadPem {
            cert: cert_path.to_path_buf(),
            key: key_path.to_path_buf(),
            source,
        })
}

/// Binds and serves `router` according to `config.tls.mode` with graceful shutdown support.
///
/// - [`TlsMode::Rustls`]: terminates TLS directly using PEM cert/key files via `rustls`.
/// - [`TlsMode::ReverseProxy`]: listens on plain TCP behind a TLS-terminating reverse proxy
///   such as Caddy or Nginx.
pub async fn serve<F>(config: &ServerConfig, router: Router, shutdown: F) -> Result<(), TlsError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let addr = config.bind_socket_addr()?;
    let drain_timeout = Duration::from_secs(config.server.graceful_shutdown_secs);

    match config.tls.mode {
        TlsMode::Rustls => {
            let cert_path = config.tls.cert_path.as_deref().ok_or_else(|| {
                ConfigError::Validation(
                    "tls.cert_path is required when tls.mode = \"rustls\"".to_owned(),
                )
            })?;
            let key_path = config.tls.key_path.as_deref().ok_or_else(|| {
                ConfigError::Validation(
                    "tls.key_path is required when tls.mode = \"rustls\"".to_owned(),
                )
            })?;

            let tls_config = load_rustls_config(cert_path, key_path).await?;
            let handle = Handle::new();
            let shutdown_handle = handle.clone();

            tokio::spawn(async move {
                shutdown.await;
                info!(
                    drain_secs = drain_timeout.as_secs(),
                    "shutdown signal received; draining TLS connections"
                );
                shutdown_handle.graceful_shutdown(Some(drain_timeout));
            });

            info!(
                bind_addr = %addr,
                server_name = %config.server.server_name,
                tls_mode = "rustls",
                "LibreOkey authoritative server listening"
            );

            axum_server::bind_rustls(addr, tls_config)
                .handle(handle)
                .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
            Ok(())
        }
        TlsMode::ReverseProxy => {
            let listener = TcpListener::bind(addr).await?;
            let local_addr = listener.local_addr()?;

            info!(
                bind_addr = %local_addr,
                server_name = %config.server.server_name,
                tls_mode = "reverse_proxy",
                "LibreOkey authoritative server listening"
            );

            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                shutdown.await;
                info!(
                    drain_secs = drain_timeout.as_secs(),
                    "shutdown signal received; draining reverse-proxy connections"
                );
            })
            .await?;
            Ok(())
        }
    }
}

/// Resolves when the process receives `SIGINT` (`Ctrl+C`) or Unix `SIGTERM`.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[tokio::test]
    async fn load_rustls_config_accepts_valid_pem_pair() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("self-signed test cert should generate");
        let dir = std::env::temp_dir().join(format!("libreokey-tls-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir should create");

        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).expect("cert pem write");
        std::fs::write(&key_path, certified.key_pair.serialize_pem()).expect("key pem write");

        let loaded = load_rustls_config(&cert_path, &key_path).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(loaded.is_ok(), "valid PEM pair must load: {loaded:?}");
    }

    #[tokio::test]
    async fn load_rustls_config_rejects_missing_files() {
        let missing_cert = Path::new("/nonexistent/libreokey/cert.pem");
        let missing_key = Path::new("/nonexistent/libreokey/key.pem");

        let err = load_rustls_config(missing_cert, missing_key)
            .await
            .expect_err("missing PEM files must fail");
        assert!(matches!(err, TlsError::LoadPem { .. }));
    }
}
