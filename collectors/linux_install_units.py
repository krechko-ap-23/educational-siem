import fcntl
import os
import re
import stat
import subprocess
import tempfile

from pathlib import Path

if __package__:
    from .linux_install_prepare import (
        check_directory,
        check_private_file,
        exists,
    )
else:
    from linux_install_prepare import (
        check_directory,
        check_private_file,
        exists,
    )


SYSTEMD_DIR = Path("/etc/systemd/system")


def render_units(instance, profile, paths):
    if not re.fullmatch(
        r"[a-z0-9][a-z0-9-]{0,40}", instance
    ):
        raise ValueError("Invalid instance name")

    if profile not in ("system", "docker"):
        raise ValueError("Invalid collector profile")

    for path in paths.values():
        if not re.fullmatch(
            r"/[A-Za-z0-9._/-]+", str(path)
        ):
            raise ValueError("Unsafe systemd path")

    prefix = f"siem-lab-agent-{instance}"

    code = paths["code"] / "collectors"
    env = paths["config"] / "collector.env"
    state = paths["state"]

    units = {}

    def service(
        role,
        script,
        *,
        arguments="",
        continuous=False,
        docker=False,
        network=True,
        home_access="read-only",
    ):
        name = f"{prefix}-{role}.service"

        lines = [
            "[Unit]",
            f"Description=SIEM LAB {instance} {role}",
        ]

        if network:
            lines += [
                "Wants=network-online.target",
                "After=network-online.target",
            ]

        if docker:
            lines += [
                "Wants=docker.service",
                "After=docker.service",
            ]

        lines += [
            "",
            "[Service]",
            "Type=simple" if continuous else "Type=oneshot",
            "User=root",
            "Group=root",
            "UMask=0077",
            "Environment=PYTHONUNBUFFERED=1",
            f"EnvironmentFile={env}",
            f"WorkingDirectory={code}",
        ]

        if docker:
            lines.append(
                "Environment=DOCKER_HOST=unix:///var/run/docker.sock"
            )

        command = (
            f"/usr/bin/python3 -B {code / script}"
        )

        if arguments:
            command += " " + arguments

        lines += [
            f"ExecStart={command}",
            "NoNewPrivileges=true",
            "PrivateTmp=true",
            f"ProtectHome={home_access}",
            "ProtectSystem=strict",
            f"ReadWritePaths={state}",
        ]

        if continuous:
            lines += [
                "Restart=always",
                "RestartSec=5s",
                "TimeoutStopSec=20s",
                "",
                "[Install]",
                "WantedBy=multi-user.target",
            ]
        else:
            lines.append("TimeoutStartSec=120")

        units[name] = (
            "\n".join(lines) + "\n"
        ).encode("utf-8")

    def timer(role, interval):
        name = f"{prefix}-{role}.timer"

        lines = [
            "[Unit]",
            f"Description=SIEM LAB {instance} {role} timer",
            "",
            "[Timer]",
            "OnActiveSec=10s",
            f"OnUnitInactiveSec={interval}s",
            "AccuracySec=1s",
            f"Unit={prefix}-{role}.service",
            "",
            "[Install]",
            "WantedBy=timers.target",
        ]

        units[name] = (
            "\n".join(lines) + "\n"
        ).encode("utf-8")

    if profile == "system":
        roles = {
            "journald": "journald_once.py",
            "security": "linux01/journald_security_once.py",
            "auditd": "linux01/auditd_once.py",
        }

        for role, script in roles.items():
            service(role, script)
            timer(role, 30)

    else:
        service(
            "nginx",
            "linux02/collect_once.py",
            docker=True,
        )

        timer("nginx", 60)

        service(
            "docker-capture",
            "linux02/docker_events_agent.py",
            arguments="capture",
            continuous=True,
            docker=True,
            network=False,
            home_access="true",
        )

        service(
            "docker-delivery",
            "linux02/docker_events_agent.py",
            arguments="deliver",
            continuous=True,
            home_access="true",
        )

    return units


def activation_units(units):
    return sorted(
        name
        for name, content in units.items()
        if (
            name.endswith(".timer")
            or b"Type=simple\n" in content
        )
    )


def unit_info(name):
    result = subprocess.run(
        [
            "systemctl", "show",
            "--no-pager",
            "--property=LoadState",
            "--property=FragmentPath",
            "--property=DropInPaths",
            name,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )

    info = dict(
        line.split("=", 1)
        for line in result.stdout.splitlines()
        if "=" in line
    )

    if (
        "LoadState" not in info
        or (
            result.returncode
            and info["LoadState"] != "not-found"
        )
    ):
        raise RuntimeError(
            f"Cannot inspect systemd unit: {name}"
        )

    return info


def verify_units(units):
    with tempfile.TemporaryDirectory(
        prefix="siem-unit-check-"
    ) as directory:
        root = Path(directory)

        for name, content in units.items():
            (root / name).write_bytes(content)

        subprocess.run(
            [
                "systemd-analyze",
                "verify",
                *(str(root / name) for name in units),
            ],
            check=True,
            timeout=60,
        )


def reload_manager():
    subprocess.run(
        ["systemctl", "daemon-reload"],
        check=True,
        timeout=30,
    )


def verify_unit_file(path, content):
    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        raise RuntimeError(
            f"Unsafe existing unit: {path.name}"
        )

    if path.read_bytes() != content:
        raise RuntimeError(
            f"Existing unit differs: {path.name}"
        )


def register_locked(units, directory):
    present = [
        exists(directory / name)
        for name in units
    ]

    if any(present) and not all(present):
        raise RuntimeError(
            "Partial systemd installation; inspection required"
        )

    already_installed = all(present)

    for name, content in units.items():
        path = directory / name

        if already_installed:
            verify_unit_file(path, content)

        info = unit_info(name)

        if info.get("DropInPaths"):
            raise RuntimeError(
                f"Unexpected systemd drop-ins: {name}"
            )

        if info["LoadState"] == "not-found":
            if info.get("FragmentPath"):
                raise RuntimeError(
                    f"Unexpected unit path: {name}"
                )

            continue

        if (
            not already_installed
            or info["LoadState"] != "loaded"
            or info.get("FragmentPath") != str(path)
        ):
            raise RuntimeError(
                f"Systemd unit conflict: {name}"
            )

    verify_units(units)

    if already_installed:
        reload_manager()
        print("Existing systemd units preserved")
        return False

    created = []

    try:
        for name, content in units.items():
            path = directory / name

            fd = os.open(
                path,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW,
                0o644,
            )

            created.append(path)

            with os.fdopen(fd, "wb") as output:
                os.fchmod(output.fileno(), 0o644)
                output.write(content)
                output.flush()
                os.fsync(output.fileno())

        reload_manager()

    except BaseException:
        for path in reversed(created):
            path.unlink(missing_ok=True)

        try:
            reload_manager()
        except (OSError, subprocess.SubprocessError):
            pass

        raise

    print("Systemd units registered")
    return True


def register_units(
    instance,
    profile,
    paths,
    directory=SYSTEMD_DIR,
):
    units = render_units(
        instance, profile, paths
    )

    for parent in (
        *reversed(directory.parents),
        directory,
    ):
        check_directory(parent)

    lock_path = (
        paths["config"].parent
        / f".{instance}.prepare.lock"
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

        register_locked(units, directory)

    print("Units available for explicit activation:")

    for name in activation_units(units):
        print(" ", name)

    print("No units enabled or started by installer")
