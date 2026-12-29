-- PostgreSQL 16 schema for ZeroTrust Twin (NovaPay live duels + real multi-target scans)
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS projects (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name        TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('twin','repo','openapi','dynamic')),
  target_ref  TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (source_type, target_ref)
);

CREATE TABLE IF NOT EXISTS scans (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id      UUID REFERENCES projects(id) ON DELETE CASCADE,
  source_type     TEXT NOT NULL CHECK (source_type IN ('twin','repo','openapi','dynamic')),
  target_name     TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('running','completed','failed')),
  max_cvss        DOUBLE PRECISION NOT NULL DEFAULT 0,
  total_findings  INTEGER NOT NULL DEFAULT 0,
  critical_count  INTEGER NOT NULL DEFAULT 0,
  high_count      INTEGER NOT NULL DEFAULT 0,
  summary_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);

CREATE TABLE IF NOT EXISTS scan_findings (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id       UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  finding_key   TEXT NOT NULL,
  category      TEXT NOT NULL CHECK (category IN ('sast','cve','openapi','runtime')),
  title         TEXT NOT NULL,
  severity      TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  cvss          DOUBLE PRECISION NOT NULL,
  location      TEXT NOT NULL,
  description   TEXT NOT NULL,
  evidence      TEXT,
  remediation   TEXT NOT NULL,
  cwe           TEXT,
  cve_id        TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);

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
