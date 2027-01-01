"""Pull Cowrie logs from the honeypot server to this PC over SSH.

The PC always starts the connection; the server has no credentials for, or
route to, this network. The key can run exactly one read-only program there
(deploy/server/honeytrail-logs). The server is assumed to be compromised one
day, so its answers are checked and capped before anything is written.
"""

from __future__ import annotations

import json
import re
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path

MAX_CHUNK = 50_000_000
MAX_FILE = 500_000_000
MAX_FILES = 60
MAX_SECONDS = 300
DAY = re.compile(r"\d{4}-\d{2}-\d{2}")

Remote = Callable[[str], bytes]


def ssh_remote(host: str, port: str, key: str, user: str = "logpull") -> Remote:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", host) or not port.isdecimal():
        raise ValueError("HONEYPOT_HOST or HONEYPOT_PORT in .env is not valid")
    if not Path(key).expanduser().is_file():
        raise ValueError(f"HONEYPOT_KEY does not exist: {key}")
    base = ["ssh", "-T", "-p", port, "-i", str(Path(key).expanduser()), "-l", user]
    for option in (
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes",  # an unknown or changed host key is an error
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ConnectTimeout=15",
        "ServerAliveInterval=15",
    ):
        base += ["-o", option]

    def remote(command: str) -> bytes:
        process = subprocess.Popen(  # noqa: S603
            [*base, host, command], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL
        )
        # Also ends a connection that is kept open with a trickle of data.
        timer = threading.Timer(MAX_SECONDS, process.kill)
        timer.start()
        try:
            data = process.stdout.read(MAX_CHUNK + 1) if process.stdout else b""
        finally:
            timer.cancel()
        if len(data) > MAX_CHUNK:
            process.kill()
            process.wait()
            raise RuntimeError("the server sent more data than it should; stopping")
        if process.wait(timeout=30) != 0:
            raise RuntimeError(f"ssh failed with exit code {process.returncode}")
        return data

    return remote


def pull(remote: Remote, folder: Path, feed: Path) -> dict[str, int]:
    """Fetch new log lines. Returns bytes added per day.

    Each line goes to the feed file Wazuh watches and to a daily archive file.
    The archive's size is the resume point and is written last, so a crash in
    between repeats lines (the exporter ignores repeats) and never loses any.
    """
    listing = json.loads(remote("list"))
    if not isinstance(listing, dict) or len(listing) > MAX_FILES:
        raise ValueError("unexpected answer from the server")
    folder.mkdir(parents=True, exist_ok=True)
    added = {}
    for day, size in sorted(listing.items()):
        # The day becomes a local file name, so nothing but a date is accepted.
        if not DAY.fullmatch(day) or type(size) is not int:
            raise ValueError("unexpected answer from the server")
        target = folder / f"cowrie.json.{day}"
        have = target.stat().st_size if target.exists() else 0
        while have < min(size, MAX_FILE):
            data = remote(f"read {day} {have}")
            # Keep whole lines only; a half-written last line comes next time.
            data = data[: data.rfind(b"\n") + 1]
            if not data:
                break
            for path in (feed, target):
                with open(path, "ab") as out:
                    out.write(data)
            have += len(data)
            added[day] = added.get(day, 0) + len(data)
    return added
