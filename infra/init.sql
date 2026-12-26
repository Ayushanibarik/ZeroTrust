# PostgreSQL 16 schema for persistent battle ledgers (optional locally; engine falls back cleanly to memory)
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS duel_runs (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  target_name         TEXT NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('idle','scanning','dueling','hardened','failed')),
  initial_max_cvss    DOUBLE PRECISION NOT NULL DEFAULT 0,
  current_max_cvss    DOUBLE PRECISION NOT NULL DEFAULT 0,
  exploits_proven     INTEGER NOT NULL DEFAULT 0,
  exploits_blocked    INTEGER NOT NULL DEFAULT 0,
  regressions_passed  INTEGER NOT NULL DEFAULT 0,
  prev_event_hash     TEXT NOT NULL DEFAULT 'GENESIS',
  started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  finished_at         TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS findings (
  id              TEXT PRIMARY KEY,
  duel_id         UUID REFERENCES duel_runs(id) ON DELETE CASCADE,
  cwe             TEXT NOT NULL,
  title           TEXT NOT NULL,
  severity        TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  cvss            DOUBLE PRECISION NOT NULL,
  symbol          TEXT NOT NULL,
  endpoint        TEXT NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('discovered','proven','patched','verified','regressed')),
  poc_evidence    JSONB,
  patch_diff      TEXT,
  regression_ok   BOOLEAN,
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS battle_events (
  id          BIGSERIAL PRIMARY KEY,
  duel_id     UUID NOT NULL REFERENCES duel_runs(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  team        TEXT NOT NULL CHECK (team IN ('system','red','blue')),
  event_type  TEXT NOT NULL,
  payload     JSONB NOT NULL,
  prev_hash   TEXT NOT NULL,
  event_hash  TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (duel_id, seq)
);
