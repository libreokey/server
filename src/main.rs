//! Binary entrypoint for the LibreOkey authoritative multiplayer game server.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use libreokey_server::app::{AppState, build_router};
use libreokey_server::auth::{DEFAULT_CLEANUP_INTERVAL, spawn_inactive_account_cleanup};
use libreokey_server::collusion::spawn_collusion_analysis_worker_with_shadow_queue;
use libreokey_server::config::ServerConfig;
use libreokey_server::db::DatabasePool;
use libreokey_server::tls;
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let config_path = match parse_config_arg(std::env::args().skip(1)) {
        Ok(path) => path,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };

    let config = match ServerConfig::load(config_path.as_deref()) {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            error!(error = %err, "failed to load or validate server configuration");
            return ExitCode::FAILURE;
        }
    };

    info!(
        server_name = %config.server.server_name,
        is_official = config.server.is_official,
        bind_addr = %config.server.bind_addr,
        tls_mode = ?config.tls.mode,
        "starting LibreOkey authoritative server"
    );

    let db = match DatabasePool::connect(&config.database).await {
        Ok(pool) => pool,
        Err(err) => {
            error!(error = %err, "failed to connect to PostgreSQL");
            return ExitCode::FAILURE;
        }
    };

    if config.database.run_migrations_on_startup {
        info!("running embedded PostgreSQL migrations");
        if let Err(err) = db.run_migrations().await {
            error!(error = %err, "failed to run PostgreSQL migrations");
            db.close().await;
            return ExitCode::FAILURE;
        }
    }

    let state = AppState::new(Arc::clone(&config), db.clone());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut cleanup_shutdown_rx = shutdown_rx.clone();
    let cleanup_handle = spawn_inactive_account_cleanup(
        Arc::clone(state.auth()),
        DEFAULT_CLEANUP_INTERVAL,
        async move {
            let _ = cleanup_shutdown_rx.wait_for(|&stopped| stopped).await;
        },
    );

    let collusion_handle = if config.anti_cheat.collusion.enabled {
        let mut collusion_shutdown_rx = shutdown_rx.clone();
        Some(spawn_collusion_analysis_worker_with_shadow_queue(
            Arc::clone(state.collusion_store()),
            Arc::clone(state.collusion_guard()),
            Arc::clone(state.shadow_queue()),
            config.anti_cheat.clone(),
            async move {
                let _ = collusion_shutdown_rx.wait_for(|&stopped| stopped).await;
            },
        ))
    } else {
        None
    };

    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        tls::shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    let router = build_router(state);
    let mut serve_shutdown_rx = shutdown_rx;
    let serve_result = tls::serve(&config, router, async move {
        let _ = serve_shutdown_rx.wait_for(|&stopped| stopped).await;
    })
    .await;

    let _ = shutdown_tx.send(true);
    let _ = cleanup_handle.await;
    if let Some(handle) = collusion_handle {
        let _ = handle.await;
    }
    db.close().await;

    match serve_result {
        Ok(()) => {
            info!("LibreOkey authoritative server stopped cleanly");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "server exited with error");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("libreokey_server=info,sqlx=warn"));

    let log_json = std::env::var("LIBREOKEY_LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false);

    if log_json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

fn parse_config_arg<I>(mut args: I) -> Result<Option<PathBuf>, String>
where
    I: Iterator<Item = String>,
{
    let mut config_path = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing path after --config".to_owned())?;
                config_path = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                return Err(
                    "Usage: libreokey-server [--config <path>]\n\nEnvironment:\n  LIBREOKEY_CONFIG   Path to TOML configuration file\n  LIBREOKEY_*        Configuration overrides (see config.example.toml)"
                        .to_owned(),
                );
            }
            other => {
                return Err(format!(
                    "unknown argument '{other}' (expected --config <path>)"
                ));
            }
        }
    }
    Ok(config_path)
}
