import json
import re
import sqlite3

from contextlib import closing, contextmanager
from pathlib import Path


MAX_TIMESTAMP = 2**63 - 1
RETENTION_NS = 300 * 1_000_000_000


class DockerEventQueue:
    def __init__(self, path):
        self.path = Path(path)

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700,
        )

        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")

            db.executescript("""
                CREATE TABLE IF NOT EXISTS queue (
                    event_id TEXT PRIMARY KEY,
                    timestamp_ns INTEGER NOT NULL,
                    event_json TEXT NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0
                        CHECK (delivered IN (0, 1))
                );

                CREATE INDEX IF NOT EXISTS idx_queue_pending
                ON queue (
                    delivered,
                    timestamp_ns,
                    event_id
                );

                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                );

                INSERT OR IGNORE INTO metadata (key, value)
                VALUES ('cursor_ns', 0);
            """)

        self.path.chmod(0o600)

    def connect(self):
        db = sqlite3.connect(
            str(self.path),
            timeout=10,
        )

        db.execute("PRAGMA synchronous=FULL")

        return db

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db

    def cursor(self):
        with closing(self.connect()) as db:
            return db.execute("""
                SELECT value
                FROM metadata
                WHERE key = 'cursor_ns'
            """).fetchone()[0]

    @staticmethod
    def validate_timestamp(value):
        if (
            type(value) is not int
            or not 0 < value <= MAX_TIMESTAMP
        ):
            raise ValueError("Invalid timestamp")

    def initialize_cursor(self, timestamp_ns):
        self.validate_timestamp(timestamp_ns)

        with self.transaction() as db:
            db.execute("""
                UPDATE metadata
                SET value = ?
                WHERE key = 'cursor_ns'
                  AND value = 0
            """, (timestamp_ns,))

    def enqueue(self, event):
        payload = event["payload"]

        event_id = payload.get("docker_event_id")
        timestamp_ns = payload.get("docker_time_ns")

        if (
            not isinstance(event_id, str)
            or not re.fullmatch(r"[0-9a-f]{64}", event_id)
            or payload.get("docker_log_id") != event_id
        ):
            raise ValueError("Invalid Docker event ID")

        self.validate_timestamp(timestamp_ns)

        data = json.dumps(
            event,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

        with self.transaction() as db:
            existing = db.execute("""
                SELECT event_json
                FROM queue
                WHERE event_id = ?
            """, (event_id,)).fetchone()

            if existing is not None:
                if existing[0] != data:
                    raise ValueError(
                        "Docker event ID collision"
                    )

                inserted = False

            else:
                db.execute("""
                    INSERT INTO queue (
                        event_id,
                        timestamp_ns,
                        event_json
                    )
                    VALUES (?, ?, ?)
                """, (
                    event_id,
                    timestamp_ns,
                    data,
                ))

                inserted = True

            db.execute("""
                UPDATE metadata
                SET value = MAX(value, ?)
                WHERE key = 'cursor_ns'
            """, (timestamp_ns,))

        return inserted

    def pending(self, limit=100):
        if type(limit) is not int or limit <= 0:
            raise ValueError("Invalid limit")

        with closing(self.connect()) as db:
            rows = db.execute("""
                SELECT event_json
                FROM queue
                WHERE delivered = 0
                ORDER BY timestamp_ns, event_id
                LIMIT ?
            """, (limit,)).fetchall()

        return [json.loads(row[0]) for row in rows]

    def acknowledge(self, event_id):
        with self.transaction() as db:
            result = db.execute("""
                UPDATE queue
                SET delivered = 1
                WHERE event_id = ?
                  AND delivered = 0
            """, (event_id,))

            return result.rowcount == 1

    def pending_count(self):
        with closing(self.connect()) as db:
            return db.execute("""
                SELECT COUNT(*)
                FROM queue
                WHERE delivered = 0
            """).fetchone()[0]

    def prune(self):
        with self.transaction() as db:
            cursor = db.execute("""
                SELECT value
                FROM metadata
                WHERE key = 'cursor_ns'
            """).fetchone()[0]

            cutoff = max(0, cursor - RETENTION_NS)

            result = db.execute("""
                DELETE FROM queue
                WHERE delivered = 1
                  AND timestamp_ns < ?
            """, (cutoff,))

            return result.rowcount
