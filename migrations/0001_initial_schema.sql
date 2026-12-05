-- LibreOkey authoritative server initial PostgreSQL schema.
-- Covers accounts, sessions, lobby/friend/ranked tables, match history,
-- participants (with collusion metadata), server-verified achievements,
-- and per-ladder skill ratings.

CREATE TABLE accounts (
    id UUID PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    username_normalized TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    recovery_code_hash TEXT NOT NULL,
    device_fingerprint_hash TEXT,
    last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    trust_score DOUBLE PRECISION NOT NULL DEFAULT 1.0
        CHECK (trust_score >= 0.0 AND trust_score <= 1.0),
    is_shadow_queued BOOLEAN NOT NULL DEFAULT FALSE,
    clean_training_matches INTEGER NOT NULL DEFAULT 0
        CHECK (clean_training_matches >= 0)
);

CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    device_fingerprint_hash TEXT NOT NULL,
    last_ip INET,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE tables (
    id UUID PRIMARY KEY,
    room_code TEXT UNIQUE,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    variant_id TEXT NOT NULL,
    play_mode TEXT NOT NULL,
    rules_json JSONB NOT NULL,
    password_hash TEXT,
    host_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
    status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE matches (
    id UUID PRIMARY KEY,
    table_id UUID REFERENCES tables(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    variant_id TEXT NOT NULL,
    play_mode TEXT NOT NULL,
    ladder_key TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    summary_json JSONB
);

CREATE TABLE match_participants (
    match_id UUID NOT NULL REFERENCES matches(id) ON DELETE CASCADE,
    seat SMALLINT NOT NULL CHECK (seat >= 0 AND seat <= 3),
    account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
    is_ai BOOLEAN NOT NULL DEFAULT FALSE,
    ip_prefix CIDR,
    device_fingerprint_hash TEXT,
    score_delta INTEGER NOT NULL DEFAULT 0,
    won BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (match_id, seat)
);

CREATE TABLE account_achievements (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    achievement_id TEXT NOT NULL,
    unlocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    match_id UUID REFERENCES matches(id) ON DELETE SET NULL,
    PRIMARY KEY (account_id, achievement_id)
);

CREATE TABLE ratings (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    ladder_key TEXT NOT NULL,
    mu DOUBLE PRECISION NOT NULL,
    sigma DOUBLE PRECISION NOT NULL,
    matches_played INTEGER NOT NULL DEFAULT 0 CHECK (matches_played >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, ladder_key)
);

-- Inactive account cleanup sweep (e.g., 180-day TTL on official servers).
CREATE INDEX idx_accounts_last_active_at
    ON accounts (last_active_at);

-- Anti-cheat trust & shadow-queue matchmaking lookups.
CREATE INDEX idx_accounts_shadow_queue
    ON accounts (is_shadow_queued, trust_score);

-- Session lookup and expiry cleanup.
CREATE INDEX idx_sessions_account_id
    ON sessions (account_id);

CREATE INDEX idx_sessions_active_expires_at
    ON sessions (expires_at)
    WHERE revoked_at IS NULL;

-- Lobby browser filtering and active OKY-XXXX room code resolution.
CREATE INDEX idx_tables_status_kind_variant
    ON tables (status, kind, variant_id);

CREATE INDEX idx_tables_active_room_code
    ON tables (room_code)
    WHERE room_code IS NOT NULL AND status <> 'closed';

-- Leaderboard time-window queries (weekly / monthly / all-time per ladder).
CREATE INDEX idx_matches_finished_ladder
    ON matches (finished_at DESC, ladder_key)
    WHERE finished_at IS NOT NULL;

-- Player match history and anti-collusion graph lookups.
CREATE INDEX idx_match_participants_account_id
    ON match_participants (account_id)
    WHERE account_id IS NOT NULL;

CREATE INDEX idx_match_participants_ip_prefix
    ON match_participants (ip_prefix)
    WHERE ip_prefix IS NOT NULL;

CREATE INDEX idx_match_participants_device_fp
    ON match_participants (device_fingerprint_hash)
    WHERE device_fingerprint_hash IS NOT NULL;

-- Achievement rarity / prevalence calculation.
CREATE INDEX idx_account_achievements_achievement_id
    ON account_achievements (achievement_id);

-- Ranked ladder ordering.
CREATE INDEX idx_ratings_ladder_mu
    ON ratings (ladder_key, mu DESC);
