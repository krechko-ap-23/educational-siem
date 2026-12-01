#!/usr/bin/env python3

import argparse
import fcntl
import json
import os
import subprocess
import sys
import tempfile

from pathlib import Path

if __package__:
    from .install_linux import (
        installation_paths,
        require_tool,
    )

    from .linux_install_prepare import (
        check_directory,
        check_private_file,
        exists,
    )

    from .linux_install_units import (
        SYSTEMD_DIR,
        render_units,
        activation_units,
        verify_unit_file,
        unit_info,
        reload_manager,
    )
else:
    from install_linux import (
        installation_paths,
        require_tool,
    )

    from linux_install_prepare import (
        check_directory,
        check_private_file,
        exists,
    )

    from linux_install_units import (
        SYSTEMD_DIR,
        render_units,
        activation_units,
        verify_unit_file,
        unit_info,
        reload_manager,
    )


def read_profile(instance, config):
    path = config / "manifest.json"

    check_private_file(path)

    manifest = json.loads(path.read_text())

    profile = manifest.get("profile")

    if (
        profile not in ("system", "docker")
        or manifest != {
            "format_version": 1,
            "instance": instance,
            "profile": profile,
        }
    ):
        raise RuntimeError(
            "Invalid installation manifest"
        )

    return profile


def systemctl(*arguments):
    subprocess.run(
        ["systemctl", *arguments],
        check=True,
        timeout=180,
    )


def unregister_locked(units, directory):
    present = [
        exists(directory / name)
        for name in units
    ]

    if any(present) and not all(present):
        raise RuntimeError(
            "Partial systemd installation; inspection required"
        )

    installed = all(present)

    for name, content in units.items():
        path = directory / name

        if installed:
            verify_unit_file(path, content)

        info = unit_info(name)

        if info.get("DropInPaths"):
            raise RuntimeError(
                f"Unexpected systemd drop-ins: {name}"
            )

        if installed:
            if (
                info["LoadState"] != "loaded"
                or info.get("FragmentPath") != str(path)
            ):
                raise RuntimeError(
                    f"Systemd unit conflict: {name}"
                )
        else:
            if (
                info["LoadState"] != "not-found"
                or info.get("FragmentPath")
            ):
                raise RuntimeError(
                    f"Unexpected existing unit: {name}"
                )

    if not installed:
        print("Systemd units already absent")
        return False

    active = activation_units(units)

    services = sorted(
        name
        for name in units
        if name.endswith(".service")
    )

    systemctl("disable", "--now", *active)
    systemctl("stop", *services)

    stage = Path(
        tempfile.mkdtemp(
            prefix=".siem-uninstall-",
            dir=directory,
        )
    )

    moved = []

    try:
        for name in units:
            (directory / name).rename(stage / name)
            moved.append(name)

        reload_manager()

    except BaseException:
        for name in reversed(moved):
            destination = directory / name

            if exists(destination):
                raise RuntimeError(
                    f"Unit recovery conflict; backup: {stage}"
                )

            (stage / name).rename(destination)

        stage.rmdir()

        try:
            reload_manager()
        except (OSError, subprocess.SubprocessError):
            pass

        raise

    else:
        for name in moved:
            (stage / name).unlink()

        stage.rmdir()

    print("Systemd units removed")

    return True


def uninstall(instance, directory=SYSTEMD_DIR):
    if os.geteuid() != 0:
        raise RuntimeError("Run uninstaller with sudo")

    require_tool("systemctl")

    paths = installation_paths(instance)

    for path in (*paths.values(), directory):
        for parent in reversed(path.parents):
            check_directory(parent)

        check_directory(
            path,
            private=path != directory,
        )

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

        profile = read_profile(
            instance,
            paths["config"],
        )

        print("Instance:", instance)
        print("Profile:", profile)

        units = render_units(
            instance, profile, paths
        )

        unregister_locked(units, directory)

    print("Configuration and credentials preserved")
    print("Collector state and queue preserved")
    print("SIEM LINUX UNINSTALL: SUCCESS")


def main():
    parser = argparse.ArgumentParser(
        description="SIEM LAB Linux collector uninstaller"
    )

    parser.add_argument(
        "--instance",
        required=True,
    )

    args = parser.parse_args()

    os.umask(0o077)

    uninstall(args.instance)


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
