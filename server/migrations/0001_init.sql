-- Killswitch schema. Apply with:
--   npx wrangler d1 migrations apply killswitch --remote

CREATE TABLE IF NOT EXISTS devices (
  id             TEXT PRIMARY KEY,          -- random, chosen by the agent at enrollment
  name           TEXT NOT NULL,
  token_hash     TEXT NOT NULL UNIQUE,      -- SHA-256 of the agent's bearer token
  kdf_salt       TEXT NOT NULL,             -- public: lets the phone derive the signing key
  kdf_iterations INTEGER NOT NULL,
  key_check      TEXT NOT NULL,             -- HMAC(key, "ks1|keycheck|<id>"): lets the phone catch a mistyped passphrase
  platform       TEXT,
  hostname       TEXT,
  created_at     INTEGER NOT NULL,
  last_seen      INTEGER,
  last_ip        TEXT,
  last_location  TEXT,
  agent_version  TEXT,
  health         TEXT                       -- JSON readiness report from the agent
);

CREATE TABLE IF NOT EXISTS commands (
  id             TEXT PRIMARY KEY,          -- random nonce; part of the signed message
  device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  cmd            TEXT NOT NULL CHECK (cmd IN ('ping', 'wipe')),
  status         TEXT NOT NULL,
  armed_at       INTEGER NOT NULL,
  arm_expires_at INTEGER NOT NULL,
  issued_at      INTEGER NOT NULL,
  mac            TEXT,                      -- HMAC-SHA256 computed on the phone; the server cannot make one
  queued_at      INTEGER,
  release_at     INTEGER,
  delivered_at   INTEGER,
  updated_at     INTEGER NOT NULL,
  detail         TEXT
);
CREATE INDEX IF NOT EXISTS commands_device_status ON commands (device_id, status);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS enroll_codes (
  code_hash  TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_events (
  id   INTEGER PRIMARY KEY AUTOINCREMENT,
  at   INTEGER NOT NULL,
  ip   TEXT NOT NULL,
  kind TEXT NOT NULL                        -- pw_fail | totp_fail | enroll_fail | login
);
CREATE INDEX IF NOT EXISTS auth_events_at ON auth_events (at);

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('totp_last_step', '0');
