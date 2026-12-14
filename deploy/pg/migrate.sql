-- migrate.sql -- stale-message backup (cold copy, never authoritative)
-- 7d retention by pg_backup sweep; run once at deploy.
CREATE TABLE IF NOT EXISTS messages (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ NOT NULL DEFAULT now(),
    origin        TEXT NOT NULL,
    target        TEXT NOT NULL,
    verb          TEXT NOT NULL,
    payload       TEXT,
    stale_reason  TEXT,
    hops          INT
);
CREATE INDEX IF NOT EXISTS idx_messages_target_ts ON messages (target, ts);
-- retention job (example, run via cron or pg_cron):
-- DELETE FROM messages WHERE ts < now() - interval '7 days';
