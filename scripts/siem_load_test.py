import hashlib
import http.client
import json
import math
import os
import secrets
import statistics
import subprocess
import sys
import time

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from urllib.parse import urlsplit
from uuid import uuid4


url = urlsplit(os.environ.get("DATABASE_URL", ""))

if (
    os.environ.get("SIEM_LOAD_ISOLATED") != "1"
    or url.scheme != "postgresql"
    or url.hostname != "db"
    or url.username != "siem_verify"
    or url.path != "/siem_verify"
):
    raise SystemExit(
        "Load testing requires an isolated verification database"
    )


from sqlalchemy import func, insert, select, text

from app.database import SessionLocal
from app.models import Agent, Alert, Event, Server
from app.correlate import run_training_rule


def now():
    return datetime.now(timezone.utc)


def emit(label, data):
    print(
        label,
        json.dumps(data, ensure_ascii=False),
        flush=True,
    )


def count_events():
    with SessionLocal() as db:
        return db.scalar(
            select(func.count()).select_from(Event)
        )


def prepare_agents():
    tokens = []

    with SessionLocal.begin() as db:
        identity = db.execute(
            text("SELECT current_database(), current_user")
        ).one()

        if tuple(identity) != ("siem_verify", "siem_verify"):
            raise RuntimeError("Unexpected database identity")

        for model in (Server, Agent, Event, Alert):
            count = db.scalar(
                select(func.count()).select_from(model)
            )

            if count:
                raise RuntimeError(
                    "Verification database must be empty"
                )

        server = Server(
            hostname="load-test-server",
            description="Isolated performance benchmark",
        )
        db.add(server)
        db.flush()

        for index in range(8):
            token = "siem_agent_" + secrets.token_urlsafe(32)

            db.add(Agent(
                server_id=server.id,
                name=f"load-agent-{index + 1}",
                version="benchmark",
                token_hash=hashlib.sha256(
                    token.encode("utf-8")
                ).hexdigest(),
                is_active=True,
            ))

            tokens.append(token)

    return tokens


def wait_for_api(process):
    deadline = time.monotonic() + 30

    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("API process exited")

        connection = http.client.HTTPConnection(
            "127.0.0.1", 8000, timeout=2
        )

        try:
            connection.request("GET", "/health/db")
            response = connection.getresponse()
            response.read()

            if response.status == 200:
                return

        except (OSError, http.client.HTTPException):
            pass

        finally:
            connection.close()

        time.sleep(0.5)

    raise RuntimeError("API startup timeout")


def worker(token, indexes, run_id):
    connection = http.client.HTTPConnection(
        "127.0.0.1", 8000, timeout=10
    )

    statuses = Counter()
    latencies = []
    consecutive_errors = 0

    try:
        for index in indexes:
            body = json.dumps({
                "occurred_at": now().isoformat(),
                "severity": "info",
                "source": "linux.journald",
                "message": "Synthetic benchmark event",
                "payload": {
                    "journal_cursor": (
                        f"load-{run_id}-{index}"
                    ),
                    "synthetic": True,
                    "event_type": "load_test",
                },
            }).encode("utf-8")

            started = time.perf_counter()

            try:
                connection.request(
                    "POST",
                    "/ingest/events",
                    body=body,
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer " + token,
                    },
                )

                response = connection.getresponse()
                response.read()

                elapsed = (
                    time.perf_counter() - started
                ) * 1000

                statuses[str(response.status)] += 1

                if response.status == 201:
                    latencies.append(elapsed)
                    consecutive_errors = 0
                else:
                    consecutive_errors += 1

            except (OSError, http.client.HTTPException):
                statuses["transport_error"] += 1
                consecutive_errors += 1
                connection.close()

            if consecutive_errors >= 5:
                break

    finally:
        connection.close()

    return statuses, latencies


def ingest_benchmark(tokens, total, workers, warmup=False):
    before = count_events()
    run_id = uuid4().hex

    statuses = Counter()
    latencies = []

    started = time.perf_counter()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                worker,
                tokens[index],
                range(index, total, workers),
                run_id,
            )
            for index in range(workers)
        ]

        for future in futures:
            result_statuses, result_latencies = (
                future.result()
            )
            statuses.update(result_statuses)
            latencies.extend(result_latencies)

    elapsed = time.perf_counter() - started

    after = count_events()
    stored = after - before

    attempted = sum(statuses.values())
    successful = statuses["201"]

    ordered = sorted(latencies)

    p95 = (
        ordered[math.ceil(0.95 * len(ordered)) - 1]
        if ordered else 0
    )

    result = {
        "requested": total,
        "workers": workers,
        "attempted": attempted,
        "successful": successful,
        "errors": attempted - successful,
        "not_attempted": total - attempted,
        "stored": stored,
        "events_before": before,
        "events_after": after,
        "elapsed_seconds": round(elapsed, 3),
        "eps": round(successful / elapsed, 2),
        "mean_ms": round(
            statistics.mean(latencies), 2
        ) if latencies else None,
        "p95_ms": round(p95, 2) if latencies else None,
        "max_ms": round(max(latencies), 2)
        if latencies else None,
        "http_statuses": dict(statuses),
    }

    emit(
        "WARMUP" if warmup else "INGEST_RESULT",
        result,
    )

    if not (
        total == attempted == successful == stored
    ):
        raise RuntimeError("Event intake verification failed")


def correlation_benchmark(groups):
    with SessionLocal.begin() as db:
        server = Server(
            hostname=f"correlation-test-{groups}"
        )
        db.add(server)
        db.flush()

        agent = Agent(
            server_id=server.id,
            name="correlation-benchmark-agent",
            is_active=True,
        )
        db.add(agent)
        db.flush()

        server_id = server.id
        agent_id = agent.id

        base = now() - timedelta(seconds=30)
        records = []

        for group in range(groups):
            ip = str(IPv4Address(
                int(IPv4Address("198.18.0.1")) + group
            ))

            for index in range(5):
                records.append({
                    "id": uuid4(),
                    "agent_id": agent_id,
                    "occurred_at": base + timedelta(
                        seconds=index * 2
                    ),
                    "source": "linux.journald",
                    "severity": "warning",
                    "message": "Synthetic SSH failure",
                    "payload": {
                        "journal_cursor": (
                            f"corr-{groups}-{group}-{index}"
                        ),
                        "synthetic": True,
                        "event_type": "authentication_failure",
                        "service": "ssh",
                        "outcome": "failure",
                        "src_ip": ip,
                    },
                })

        db.execute(insert(Event), records)

    started = time.perf_counter()

    run_training_rule(server_id=server_id)

    elapsed = time.perf_counter() - started

    with SessionLocal() as db:
        alerts = db.scalars(
            select(Alert).where(
                Alert.server_id == server_id
            )
        ).all()

        detected = len(alerts)

        valid = all(
            alert.rule_id == "ssh_failed_login_v1"
            and alert.synthetic
            and alert.event_count == 5
            and len(alert.evidence_ids) == 5
            for alert in alerts
        )

    run_training_rule(server_id=server_id)

    with SessionLocal() as db:
        repeated = db.scalar(
            select(func.count())
            .select_from(Alert)
            .where(Alert.server_id == server_id)
        )

    passed = (
        detected == groups
        and repeated == groups
        and valid
    )

    emit("CORRELATION_RESULT", {
        "events": groups * 5,
        "database_events": count_events(),
        "expected_alerts": groups,
        "detected_alerts": detected,
        "alerts_after_repeat": repeated,
        "elapsed_seconds": round(elapsed, 3),
        "valid_evidence": valid,
        "result": "PASS" if passed else "FAIL",
    })

    if not passed:
        raise RuntimeError("Correlation verification failed")


def main():
    tokens = prepare_agents()

    print("===== HTTP API BENCHMARK =====", flush=True)

    process = subprocess.Popen([
        sys.executable,
        "-m", "uvicorn",
        "app.main:app",
        "--host", "127.0.0.1",
        "--port", "8000",
        "--log-level", "warning",
        "--no-access-log",
    ])

    try:
        wait_for_api(process)

        ingest_benchmark(tokens, 20, 1, warmup=True)

        for workers in (1, 4, 8):
            ingest_benchmark(tokens, 1000, workers)

        ingest_benchmark(tokens, 10000, 8)

    finally:
        if process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    print("===== CORRELATION BENCHMARK =====", flush=True)

    for groups in (100, 500, 1000):
        correlation_benchmark(groups)

    print("LOAD_TEST: SUCCESS", flush=True)


if __name__ == "__main__":
    main()
