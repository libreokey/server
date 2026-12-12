//! PostgreSQL connection pool and embedded SQLx migration runner.

use std::time::Duration;

use sqlx::PgPool;
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use thiserror::Error;

use crate::config::DatabaseSection;

/// Compile-time embedded PostgreSQL migrations from `./migrations`.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Errors produced by PostgreSQL pool initialization, migration, or health checks.
#[derive(Debug, Error)]
pub enum DatabaseError {
    /// Failed to establish or query the PostgreSQL connection pool.
    #[error("postgresql connection or query failed: {0}")]
    Sqlx(#[from] sqlx::Error),
    /// Failed to apply an embedded SQLx schema migration.
    #[error("postgresql migration failed: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
}

/// Authoritative PostgreSQL connection pool handle used across server subsystems.
#[derive(Debug, Clone)]
pub struct DatabasePool {
    pool: PgPool,
}

impl DatabasePool {
    /// Connects to PostgreSQL using settings from [`DatabaseSection`].
    pub async fn connect(config: &DatabaseSection) -> Result<Self, DatabaseError> {
        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .acquire_timeout(Duration::from_secs(config.connect_timeout_secs))
            .connect(&config.url)
            .await?;

        Ok(Self { pool })
    }

    /// Wraps an existing [`PgPool`] (useful for integration tests with ephemeral pools).
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Returns a reference to the underlying [`PgPool`].
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Runs all embedded SQLx migrations in [`MIGRATOR`] against PostgreSQL.
    pub async fn run_migrations(&self) -> Result<(), DatabaseError> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    /// Executes a lightweight `SELECT 1` liveness probe against PostgreSQL.
    pub async fn health_check(&self) -> Result<(), DatabaseError> {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await?;
        Ok(())
    }

    /// Gracefully closes all pooled connections.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::MIGRATOR;

    #[test]
    fn embedded_migrations_define_initial_core_schema_and_indexes() {
        assert!(
            !MIGRATOR.migrations.is_empty(),
            "at least one SQLx migration must be embedded"
        );

        let initial = MIGRATOR
            .iter()
            .find(|migration| migration.version == 1)
            .expect("0001_initial_schema.sql must be embedded as version 1");
        assert_eq!(initial.description.as_ref(), "initial schema");

        let sql = initial.sql.as_ref();
        for required_table in [
            "CREATE TABLE accounts",
            "CREATE TABLE sessions",
            "CREATE TABLE tables",
            "CREATE TABLE matches",
            "CREATE TABLE match_participants",
            "CREATE TABLE account_achievements",
            "CREATE TABLE ratings",
        ] {
            assert!(
                sql.contains(required_table),
                "initial migration must define `{required_table}`"
            );
        }

        for required_index in [
            "idx_accounts_last_active_at",
            "idx_accounts_shadow_queue",
            "idx_sessions_active_expires_at",
            "idx_tables_active_room_code",
            "idx_matches_finished_ladder",
            "idx_match_participants_account_id",
            "idx_match_participants_ip_prefix",
            "idx_match_participants_device_fp",
            "idx_ratings_ladder_mu",
        ] {
            assert!(
                sql.contains(required_index),
                "initial migration must define index `{required_index}`"
            );
        }
    }

    #[test]
    fn embedded_migrations_define_collusion_graph_schema_and_indexes() {
        let migration = MIGRATOR
            .iter()
            .find(|m| m.version == 2)
            .expect("0002_collusion_graph.sql must be embedded as version 2");
        assert_eq!(migration.description.as_ref(), "collusion graph");

        let sql = migration.sql.as_ref();
        for required_table in [
            "CREATE TABLE collusion_pair_events",
            "CREATE TABLE collusion_separated_pairs",
        ] {
            assert!(
                sql.contains(required_table),
                "collusion migration must define `{required_table}`"
            );
        }

        for required_index in [
            "idx_collusion_pair_events_played_at",
            "idx_collusion_pair_events_pair",
            "idx_collusion_separated_pairs_expires_at",
        ] {
            assert!(
                sql.contains(required_index),
                "collusion migration must define index `{required_index}`"
            );
        }
    }

    #[test]
    fn embedded_migrations_define_anomaly_shadow_queue_schema_and_indexes() {
        let migration = MIGRATOR
            .iter()
            .find(|m| m.version == 3)
            .expect("0003_anomaly_shadow_queue.sql must be embedded as version 3");
        assert_eq!(migration.description.as_ref(), "anomaly shadow queue");

        let sql = migration.sql.as_ref();
        for required_table in [
            "CREATE TABLE anti_cheat_events",
            "CREATE TABLE account_trust_recovery",
        ] {
            assert!(
                sql.contains(required_table),
                "anomaly shadow queue migration must define `{required_table}`"
            );
        }

        for required_index in [
            "idx_anti_cheat_events_account_occurred_at",
            "idx_anti_cheat_events_kind_occurred_at",
        ] {
            assert!(
                sql.contains(required_index),
                "anomaly shadow queue migration must define index `{required_index}`"
            );
        }
    }
}
