import importlib.util
import json
import subprocess
import tempfile
import time
from pathlib import Path
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
module_path = ROOT / "collectors" / "journald_once.py"
spec = importlib.util.spec_from_file_location(
    "collector_delivery_check", module_path
)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

config_path = ROOT / ".siem-local" / "journald.json"
if not config_path.is_file():
    raise SystemExit("Нет локальной конфигурации сборщика.")

# Получаем исходную позицию журнала, не читая рабочий файл курсора.
result = subprocess.run(
    ["journalctl", "-n", "1", "--no-pager", "--output=json"],
    check=True, capture_output=True, text=True,
)
records = [
    json.loads(line)
    for line in result.stdout.splitlines()
    if line.strip()
]
if not records:
    raise SystemExit("Журнал пуст: исходный курсор не получен.")
initial_cursor = records[-1]["__CURSOR"]

identifier = "siem-delivery-" + uuid4().hex
message = "SIEM_DELIVERY_CHECK synthetic=true " + uuid4().hex

subprocess.run(
    ["logger", "--tag", identifier, "--priority", "user.info",
     "--", message],
    check=True,
)


def read_test_records(cursor):
    result = subprocess.run(
        [
            "journalctl",
            "--identifier=" + identifier,
            "--after-cursor=" + cursor,
            "--no-pager", "--output=json",
        ],
        check=True, capture_output=True, text=True,
    )
    return [
        json.loads(line)
        for line in result.stdout.splitlines()
        if line.strip()
    ]


for _ in range(25):
    pending = read_test_records(initial_cursor)
    if pending:
        break
    time.sleep(0.2)
else:
    raise SystemExit(
        "Тестовая запись пока не найдена в journald. "
        "Отправка не выполнялась."
    )

if len(pending) != 1 or pending[0].get("MESSAGE") != message:
    raise SystemExit("Неожиданный набор тестовых записей.")

original_normalize = collector.normalize


def normalize_test_record(record):
    event = original_normalize(record)
    event["payload"]["synthetic"] = True
    event["payload"]["test_run"] = identifier
    return event


with tempfile.TemporaryDirectory(prefix="siem-delivery-") as directory:
    local = Path(directory)
    collector.LOCAL_DIR = local
    collector.CURSOR_PATH = local / "journald.cursor"
    collector.CURSOR_PATH.write_text(
        initial_cursor + "\n", encoding="utf-8"
    )
    (local / "journald.json").write_bytes(config_path.read_bytes())
    collector.read_records = read_test_records
    collector.normalize = normalize_test_record

    collector.collect()

    saved_cursor = collector.CURSOR_PATH.read_text().strip()
    if saved_cursor != pending[0]["__CURSOR"]:
        raise RuntimeError("Тестовый курсор не подтверждён.")

print("SUCCESS: journald event delivered over HTTPS.")
print("Рабочий курсор не изменялся.")
print("Метка тестового события:", identifier)

