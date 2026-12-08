-- LibreOkey collusion graph telemetry and matchmaking pair-separation schema.
-- Stores directed per-match pair interaction metrics extracted from PublicCasual
-- and Ranked rounds (FriendTable is excluded) and the active separated-pair set
-- computed by the background Rust `petgraph` collusion analyzer.

CREATE TABLE collusion_pair_events (
    id UUID PRIMARY KEY,
    match_id UUID NOT NULL,
    table_kind TEXT NOT NULL,
    played_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    target_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    CHECK (source_account_id <> target_account_id),
    discards_to_target INTEGER NOT NULL DEFAULT 0 CHECK (discards_to_target >= 0),
    isler_tas_fed_to_target INTEGER NOT NULL DEFAULT 0 CHECK (isler_tas_fed_to_target >= 0),
    discard_pickups_by_target INTEGER NOT NULL DEFAULT 0 CHECK (discard_pickups_by_target >= 0),
    source_lost_to_target BOOLEAN NOT NULL DEFAULT FALSE,
    decisive_opposing_match BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE collusion_separated_pairs (
    account_a UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    account_b UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    CHECK (account_a < account_b),
    PRIMARY KEY (account_a, account_b),
    risk_score DOUBLE PRECISION NOT NULL CHECK (risk_score >= 0.0 AND risk_score <= 1.0),
    co_seating_score DOUBLE PRECISION NOT NULL CHECK (co_seating_score >= 0.0 AND co_seating_score <= 1.0),
    feeding_score DOUBLE PRECISION NOT NULL CHECK (feeding_score >= 0.0 AND feeding_score <= 1.0),
    one_sided_loss_score DOUBLE PRECISION NOT NULL CHECK (one_sided_loss_score >= 0.0 AND one_sided_loss_score <= 1.0),
    shared_matches INTEGER NOT NULL CHECK (shared_matches >= 0),
    cluster_size INTEGER NOT NULL DEFAULT 2 CHECK (cluster_size >= 2),
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Sliding-window lookback query for background petgraph analysis.
CREATE INDEX idx_collusion_pair_events_played_at
    ON collusion_pair_events (played_at DESC);

-- Directed pair aggregation lookups.
CREATE INDEX idx_collusion_pair_events_pair
    ON collusion_pair_events (source_account_id, target_account_id, played_at DESC);

-- Active matchmaking separation cache refresh and expiry pruning.
CREATE INDEX idx_collusion_separated_pairs_expires_at
    ON collusion_separated_pairs (expires_at);
