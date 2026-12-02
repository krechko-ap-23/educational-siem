EVENT_INPUT = """
SELECT e.id, e.agent_id, a.server_id,
       e.source, e.occurred_at, e.received_at, e.payload
FROM events e
JOIN agents a ON a.id = e.agent_id
"""

FIXTURE_INPUT = """
SELECT *
FROM jsonb_to_recordset(CAST(:events AS jsonb)) AS fixture(
    id uuid,
    agent_id uuid,
    server_id uuid,
    source text,
    occurred_at timestamptz,
    received_at timestamptz,
    payload jsonb
)
"""
