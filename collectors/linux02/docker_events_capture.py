import json
import logging
import subprocess
import time

from docker_events_normalizer import (
    SUPPORTED_ACTIONS,
    normalize_docker_event,
)


LOGGER = logging.getLogger(__name__)

REPLAY_SECONDS = 2
RETRY_SECONDS = 5


def build_command(cursor_ns):
    since = max(
        0,
        cursor_ns // 1_000_000_000 - REPLAY_SECONDS,
    )

    command = [
        "docker",
        "events",
        "--since", str(since),
        "--filter", "type=container",
    ]

    for action in sorted(SUPPORTED_ACTIONS):
        command.extend([
            "--filter",
            f"event={action}",
        ])

    command.extend([
        "--format",
        "{{json .}}",
    ])

    return command


def capture_once(queue, popen=None):
    if popen is None:
        popen = subprocess.Popen

    queue.initialize_cursor(time.time_ns())

    command = build_command(queue.cursor())

    process = popen(
        command,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    inserted = 0

    try:
        for line in process.stdout:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                LOGGER.warning(
                    "Invalid Docker JSON record"
                )
                continue

            if not isinstance(record, dict):
                LOGGER.warning(
                    "Invalid Docker event object"
                )
                continue

            if not isinstance(record.get("Action"), str):
                LOGGER.warning(
                    "Invalid Docker event action"
                )
                continue

            event = normalize_docker_event(record)

            if event is None:
                LOGGER.warning(
                    "Docker event could not be normalized"
                )
                continue

            if queue.enqueue(event):
                inserted += 1

        return_code = process.wait()

        if return_code != 0:
            raise subprocess.CalledProcessError(
                return_code,
                command,
            )

        return inserted

    finally:
        if process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        if process.stdout is not None:
            process.stdout.close()


def capture_forever(queue, retry_seconds=RETRY_SECONDS):
    while True:
        try:
            inserted = capture_once(queue)

            LOGGER.warning(
                "Docker event stream ended; "
                "queued events: %s",
                inserted,
            )

        except (
            OSError,
            subprocess.CalledProcessError,
        ) as error:
            LOGGER.warning(
                "Docker connection failed: %s",
                type(error).__name__,
            )

        LOGGER.info(
            "Reconnecting in %s seconds",
            retry_seconds,
        )

        time.sleep(retry_seconds)
