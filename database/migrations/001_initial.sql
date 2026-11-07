\set ON_ERROR_STOP on

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

-- Не допускаем одновременного применения миграций этим механизмом.
SELECT pg_advisory_xact_lock(741903, 1);

CREATE SCHEMA IF NOT EXISTS siem;

CREATE TABLE IF NOT EXISTS siem.schema_migrations (
    version integer PRIMARY KEY,
    name text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

SELECT EXISTS (
    SELECT 1 FROM siem.schema_migrations WHERE version = 1
) AS already_applied \gset

\if :already_applied
    \echo 'Migration 001 already applied; skipped.'
\else

CREATE TABLE siem.servers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname text NOT NULL UNIQUE
        CHECK (length(btrim(hostname)) BETWEEN 1 AND 253),
    platform text NOT NULL
        CHECK (platform IN ('linux', 'windows', 'other')),
    ip_address inet,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE siem.agents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id uuid NOT NULL
        REFERENCES siem.servers(id) ON DELETE RESTRICT,
    name text NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    version text
        CHECK (length(btrim(version)) BETWEEN 1 AND 50),
    enabled boolean NOT NULL DEFAULT true,
    last_seen_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (server_id, name)
);

CREATE TABLE siem.events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id uuid NOT NULL
        REFERENCES siem.agents(id) ON DELETE RESTRICT,
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    source text NOT NULL
        CHECK (length(btrim(source)) BETWEEN 1 AND 100),
    event_type text NOT NULL
        CHECK (length(btrim(event_type)) BETWEEN 1 AND 100),
    severity text NOT NULL DEFAULT 'info'
        CHECK (
            severity IN ('debug', 'info', 'warning', 'error', 'critical')
        ),
    message text NOT NULL
        CHECK (length(message) BETWEEN 1 AND 16384),
    payload jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(payload) = 'object')
);

CREATE INDEX events_occurred_at_idx
    ON siem.events (occurred_at DESC);

CREATE INDEX events_agent_occurred_at_idx
    ON siem.events (agent_id, occurred_at DESC);

INSERT INTO siem.schema_migrations (version, name)
VALUES (1, 'initial_servers_agents_events');

\endif

COMMIT;
