import fcntl
import json
import os
import pwd
import re
import ssl
import sys
import tempfile
import time

from datetime import datetime, timezone
from pathlib import Path
from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)



sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

from collector_config import (
    NoRedirect,
    agent_config_path,
    ca_path,
    configured_path,
    ingest_url,
    state_dir,
)

PROJECT_DIR = Path.home() / "educational-siem"
LOCAL_DIR = state_dir(PROJECT_DIR / ".siem-local")

LOG_PATH = configured_path(
    "SIEM_AUDIT_LOG", "/var/log/audit/audit.log"
)
STATE_PATH = LOCAL_DIR / "auditd.cursor.json"
LOCK_PATH = LOCAL_DIR / "auditd.lock"

SIEM_URL = "https://siem.lab.test:9443/ingest/events"

AUDIT_KEY_CATEGORIES = {
    "siem_file_change": "file_integrity",
    "siem_test_file": "file_integrity",
    "siem_identity_change": "identity_management",
    "siem_sudo_config": "privilege_configuration",
    "siem_ssh_config": "ssh_configuration",
    "siem_systemd_config": "service_configuration",
    "siem_audit_config": "audit_configuration",
}

AUDIT_KEYS = set(AUDIT_KEY_CATEGORIES)


HEADER = re.compile(
    r"^type=(\w+) msg=audit\((\d+(?:\.\d+)?):(\d+)\):"
)


def field(text, name):
    match = re.search(
        rf'(?:^|\s){re.escape(name)}="([^"]*)"',
        text,
    )
    if match:
        return match.group(1)

    match = re.search(
        rf"(?:^|\s){re.escape(name)}=([^\s]+)",
        text,
    )
    return match.group(1) if match else None


def path_field(text, name):
    match = re.search(
        rf'(?:^|\s){re.escape(name)}="([^"]*)"',
        text,
    )

    if match:
        value = match.group(1)
        return value if value not in ("", "(null)") else None

    value = field(text, name)

    if not value or value == "(null)":
        return None

    if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", value):
        try:
            decoded = bytes.fromhex(value).decode("utf-8")

            if "\x00" not in decoded:
                return decoded
        except (ValueError, UnicodeDecodeError):
            pass

    return value


def username(uid):
    if uid is None:
        return None

    try:
        number = int(uid)
        return pwd.getpwuid(number).pw_name
    except (ValueError, KeyError):
        return str(uid)


def save_state(inode, offset):
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=LOCAL_DIR,
            prefix="auditd-state-",
            delete=False,
        ) as output:
            temporary_path = Path(output.name)

            json.dump(
                {"inode": inode, "offset": offset},
                output,
            )
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary_path, STATE_PATH)

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def make_event(lines, audit_id, timestamp):
    syscall_record = next(
        (
            line for line in lines
            if line.startswith("type=SYSCALL ")
        ),
        None,
    )

    if syscall_record is None:
        return None

    key = field(syscall_record, "key")

    if key not in AUDIT_KEYS:
        return None

    cwd = next(
        (
            path_field(line, "cwd")
            for line in lines
            if line.startswith("type=CWD ")
        ),
        None,
    )

    path_records = []

    for line in lines:
        if not line.startswith("type=PATH "):
            continue

        name = path_field(line, "name")
        nametype = field(line, "nametype")

        if not name or name == "(null)":
            continue

        path_records.append({
            "path": name,
            "nametype": nametype,
            "item": field(line, "item"),
        })

    target_paths = list(dict.fromkeys(
        record["path"]
        for record in path_records
        if record["nametype"] in {
            "NORMAL", "CREATE", "DELETE"
        }
    ))

    path = target_paths[0] if target_paths else None

    program = field(syscall_record, "comm")
    executable = field(syscall_record, "exe")
    syscall = field(syscall_record, "SYSCALL")
    if syscall is None:
        syscall = field(syscall_record, "syscall")

    success = field(syscall_record, "success")
    auid = field(syscall_record, "auid")
    uid = field(syscall_record, "uid")

    return {
        "occurred_at": datetime.fromtimestamp(
            timestamp, timezone.utc
        ).isoformat(),
        "severity": "info" if success == "yes" else "warning",
        "source": "linux.auditd",
        "message": (
            f"auditd: {program} "
            f"{syscall} {path or 'unknown path'}"
        ),
        "payload": {
            "event_type": "file_change",
            "service": "auditd",
            "audit_id": audit_id,
            "audit_key": key,
            "audit_category": AUDIT_KEY_CATEGORIES[key],
            "path": path,
            "paths": target_paths,
            "cwd": cwd,
            "path_records": path_records,
            "program": program,
            "executable": executable,
            "syscall": syscall,
            "username": username(auid),
            "uid": uid,
            "pid": field(syscall_record, "pid"),
            "outcome": (
                "success" if success == "yes" else "failure"
            ),
            "synthetic": False,
        },
    }


def send_event(event, config, client):
    request = Request(
        ingest_url(SIEM_URL),
        data=json.dumps(event).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + config["token"],
        },
        method="POST",
    )

    with client.open(request, timeout=15) as response:
        if response.status not in (200, 201):
            raise RuntimeError(
                f"Неожиданный HTTP-статус: {response.status}"
            )

        saved = json.load(response)

    if saved["agent_id"] != config["agent_id"]:
        raise RuntimeError("Ответ содержит другого агента")

    if saved["payload"].get("audit_id") != event["payload"]["audit_id"]:
        raise RuntimeError("Идентификатор события не совпал")

    print("auditd: отправлено событие", saved["id"])


def collect():
    # Архивы перечисляем от старого к новому.
    paths = [
        LOG_PATH.with_name(f"audit.log.{i}")
        for i in range(5, 0, -1)
    ] + [LOG_PATH]

    files = []

    for path in paths:
        try:
            stat = path.stat()
        except FileNotFoundError:
            continue

        files.append((path, stat.st_ino, stat.st_size))

    if not files or files[-1][0] != LOG_PATH:
        raise RuntimeError("Основной журнал audit.log отсутствует")

    current_inode = files[-1][1]
    current_size = files[-1][2]

    if not STATE_PATH.exists():
        save_state(current_inode, current_size)
        print("Начальная позиция auditd сохранена")
        return

    state = json.loads(STATE_PATH.read_text())

    start_index = next(
        (
            i for i, (_, inode, _) in enumerate(files)
            if inode == state["inode"]
        ),
        None,
    )

    if start_index is None:
        raise RuntimeError(
            "Исходный журнал не найден среди архивов. "
            "Нельзя безопасно продолжить без проверки пропуска событий."
        )

    config = json.loads(
        agent_config_path(LOCAL_DIR / "journald.json").read_text()
    )

    client = build_opener(
        ProxyHandler({}),
        NoRedirect(),
        HTTPSHandler(
            context=ssl.create_default_context(
                cafile=str(
                    ca_path(PROJECT_DIR / "certs/siem-lab-root.crt")
                )
            )
        ),
    )

    total = 0
    group = []
    group_id = None
    group_time = None
    group_inode = None
    group_end = None

    def finish_group():
        nonlocal total

        event = make_event(group, group_id, group_time)

        if event is not None:
            send_event(event, config, client)
            total += 1

        save_state(group_inode, group_end)

    last_inode = current_inode
    last_offset = state['offset'] if state['inode'] == current_inode else 0

    for index in range(start_index, len(files)):
        path, inode, size = files[index]

        offset = (
            state["offset"]
            if index == start_index
            else 0
        )

        if offset > size:
            raise RuntimeError(
                f"Файл {path} был усечён. "
                "Требуется проверка позиции чтения."
            )

        if index > start_index and not group:
            save_state(inode, 0)

        with path.open("rb") as log:
            if os.fstat(log.fileno()).st_ino != inode:
                raise RuntimeError(
                    "Журнал изменился во время проверки. "
                    "Повтори запуск сборщика."
                )

            log.seek(offset)

            while True:
                raw = log.readline()

                if not raw:
                    break

                if not raw.endswith(b"\n"):
                    print(
                        "Неполная строка журнала. "
                        "Повторим при следующем запуске."
                    )
                    return

                end = log.tell()

                if inode == current_inode:
                    last_offset = end

                line = raw.decode(
                    "utf-8", errors="replace"
                ).strip()

                match = HEADER.match(line)

                if match is None:
                    if group:
                        group.append(line)
                        group_inode = inode
                        group_end = end
                    else:
                        save_state(inode, end)
                    continue

                timestamp = float(match.group(2))
                audit_id = (
                    match.group(2) + ":" + match.group(3)
                )

                if group and audit_id != group_id:
                    finish_group()
                    group = []

                if not group:
                    group_id = audit_id
                    group_time = timestamp

                group.append(line)
                group_inode = inode
                group_end = end

        if path != LOG_PATH:
            print(f"Проверен архив: {path.name}")

    if group:
        if time.time() - group_time < 3:
            print(
                "Ожидаем завершения последнего события auditd"
            )
            print("Всего отправлено:", total)
            return

        finish_group()

    save_state(current_inode, last_offset)
    print("Всего отправлено:", total)


def main():
    with LOCK_PATH.open("a") as lock:
        os.chmod(LOCK_PATH, 0o600)

        try:
            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError:
            print("Другой экземпляр auditd-сборщика уже работает")
            return

        collect()


if __name__ == "__main__":
    main()
