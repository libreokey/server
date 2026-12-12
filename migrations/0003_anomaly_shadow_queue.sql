-- LibreOkey bot/anomaly detection audit log and self-healing Shadow Queue recovery state.
-- Stores structured anti-cheat signals produced by server-side detectors and tracks
-- consecutive clean online matches & continuous-play session windows for silent,
-- automatic trust score recovery without permanent bans.

CREATE TABLE anti_cheat_events (
    event_id TEXT PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    match_id TEXT,
    table_id UUID,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    trust_delta DOUBLE PRECISION NOT NULL,
    metrics_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE account_trust_recovery (
    account_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    consecutive_clean_matches INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_clean_matches >= 0),
    session_window_started_at TIMESTAMPTZ,
    last_activity_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Per-account recent anomaly history lookups.
CREATE INDEX idx_anti_cheat_events_account_occurred_at
    ON anti_cheat_events (account_id, occurred_at DESC);

-- Signal-category auditing and fleet-wide anomaly diagnostics.
CREATE INDEX idx_anti_cheat_events_kind_occurred_at
    ON anti_cheat_events (kind, occurred_at DESC);
