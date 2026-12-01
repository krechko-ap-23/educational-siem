import fcntl
import json
import os
import shutil
import stat
import tempfile

from pathlib import Path

if __package__:
    from .linux_install_state import (
        initialize_system,
        initialize_docker,
        required_state_files,
    )
else:
    from linux_install_state import (
        initialize_system,
        initialize_docker,
        required_state_files,
    )


def exists(path):
    return path.exists() or path.is_symlink()


def check_directory(path, private=False):
    info = path.lstat()

    forbidden = 0o077 if private else 0o022

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & forbidden
    ):
        raise RuntimeError(
            f"Unsafe installation directory: {path}"
        )


def ensure_parent(path):
    for directory in (
        *reversed(path.parents),
        path,
    ):
        if not exists(directory):
            directory.mkdir(mode=0o700)

        check_directory(directory)


def check_private_file(path):
    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise RuntimeError(
            f"Unsafe installation file: {path}"
        )


def write_private(path, data):
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    with path.open("xb") as output:
        os.fchmod(output.fileno(), 0o600)
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def environment_value(value):
    value = str(value)

    if any(ord(char) < 32 or ord(char) == 127
           for char in value):
        raise ValueError("Invalid environment value")

    for char in ('\\', '"', '$', '`'):
        value = value.replace(char, '\\' + char)

    return '"' + value + '"'


def build_environment(args, paths):
    values = {
        "SIEM_INGEST_URL": args.url,
        "SIEM_STATE_DIR": paths["state"],
        "SIEM_AGENT_CONFIG":
            paths["config"] / "agent-token.json",
        "SIEM_CA_FILE":
            paths["config"] / "root-ca.crt",
    }

    if args.profile == "system":
        values["SIEM_AUDIT_LOG"] = (
            args.audit_log.resolve(strict=True)
        )
    else:
        values["SIEM_NGINX_COMPOSE_DIR"] = (
            args.compose_dir.resolve(strict=True)
        )

        values["SIEM_NGINX_SERVICE"] = (
            args.compose_service
        )

    return "".join(
        f"{key}={environment_value(value)}\n"
        for key, value in values.items()
    ).encode("utf-8")


def expected_files(args, paths, source, files):
    code = {}

    for name in files:
        path = source / name

        if path.is_symlink() or not path.is_file():
            raise RuntimeError(
                f"Unsafe collector source: {name}"
            )

        code[Path("collectors") / name] = (
            path.read_bytes()
        )

    manifest = {
        "format_version": 1,
        "instance": args.instance,
        "profile": args.profile,
    }

    return {
        "code": code,
        "config": {
            Path("agent-token.json"):
                args.token_file.read_bytes(),
            Path("root-ca.crt"):
                args.ca.read_bytes(),
            Path("collector.env"):
                build_environment(args, paths),
            Path("manifest.json"): (
                json.dumps(
                    manifest,
                    indent=2,
                    sort_keys=True,
                ) + "\n"
            ).encode("utf-8"),
        },
    }


def verify_existing(args, paths, expected):
    for path in paths.values():
        check_directory(path, private=True)

    for category, files in expected.items():
        root = paths[category]

        for relative, content in files.items():
            path = root / relative

            for parent in path.parents:
                if parent == root:
                    break

                check_directory(parent, private=True)

            check_private_file(path)

            if path.read_bytes() != content:
                raise RuntimeError(
                    "Existing installation differs: "
                    f"{relative}; automatic replacement refused"
                )

    for name in required_state_files(args.profile):
        check_private_file(paths["state"] / name)


def prepare_locked(
    args, paths, source, files, latest_cursor
):
    expected = expected_files(
        args, paths, source, files
    )

    existing = [exists(path) for path in paths.values()]

    if any(existing):
        if not all(existing):
            raise RuntimeError(
                "Partial installation exists; inspection required"
            )

        verify_existing(args, paths, expected)

        print(
            "Existing configuration and collector state preserved"
        )

        return False

    stages = {}
    published = []

    try:
        for name, path in paths.items():
            stages[name] = Path(
                tempfile.mkdtemp(
                    prefix=".siem-stage-",
                    dir=path.parent,
                )
            )

        for category, entries in expected.items():
            for relative, content in entries.items():
                write_private(
                    stages[category] / relative,
                    content,
                )

        state = stages["state"]

        if args.profile == "system":
            initialize_system(
                state,
                latest_cursor(),
                args.audit_log,
            )
        else:
            initialize_docker(
                state,
                args.compose_dir,
                args.compose_service,
            )

        for name, destination in paths.items():
            if exists(destination):
                raise RuntimeError(
                    "Installation destination appeared unexpectedly"
                )

            stages[name].rename(destination)
            published.append(destination)

    except BaseException:
        for destination in reversed(published):
            shutil.rmtree(
                destination,
                ignore_errors=True,
            )

        raise

    finally:
        for stage in stages.values():
            if stage.exists():
                shutil.rmtree(
                    stage,
                    ignore_errors=True,
                )

    print("Private installation directories created")
    print("Collector configuration saved")
    print("Initial collector state saved")

    return True


def prepare_installation(
    args, paths, source, files, latest_cursor
):
    for path in paths.values():
        ensure_parent(path.parent)

    lock_path = (
        paths["config"].parent
        / f".{args.instance}.prepare.lock"
    )

    fd = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
        0o600,
    )

    with os.fdopen(fd, "r+") as lock:
        check_private_file(lock_path)

        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX,
        )

        return prepare_locked(
            args, paths, source, files, latest_cursor
        )
