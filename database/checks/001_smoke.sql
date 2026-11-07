\set ON_ERROR_STOP on

BEGIN;

DO $$
DECLARE
    test_server uuid;
    test_agent uuid;
    test_event uuid;
BEGIN
    INSERT INTO siem.servers (hostname, platform)
    VALUES ('smoke-' || gen_random_uuid()::text, 'linux')
    RETURNING id INTO test_server;

    INSERT INTO siem.agents (server_id, name, version)
    VALUES (test_server, 'smoke-agent', '0.1.0')
    RETURNING id INTO test_agent;

    INSERT INTO siem.events (
        agent_id, occurred_at, source, event_type, message, payload
    )
    VALUES (
        test_agent, now(), 'smoke', 'test.event',
        'Schema verification', '{"test": true}'::jsonb
    )
    RETURNING id INTO test_event;

    IF NOT EXISTS (
        SELECT 1
        FROM siem.events e
        JOIN siem.agents a ON a.id = e.agent_id
        JOIN siem.servers s ON s.id = a.server_id
        WHERE e.id = test_event AND s.id = test_server
    ) THEN
        RAISE EXCEPTION 'Server-agent-event relationship failed';
    END IF;

    BEGIN
        INSERT INTO siem.events (
            agent_id, occurred_at, source, event_type, message
        )
        VALUES (
            gen_random_uuid(), now(), 'smoke', 'test.invalid',
            'Must be rejected'
        );

        RAISE EXCEPTION 'Foreign key verification failed';
    EXCEPTION
        WHEN foreign_key_violation THEN
            NULL;
    END;

    RAISE NOTICE 'OK: insert, relationships and foreign key verified';
END
$$;

ROLLBACK;
