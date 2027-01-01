"""The pull client against the real server-side script, without a network."""

import json
import os
import subprocess
import sys

import pytest
from conftest import ROOT

from honeytrail import pull

SCRIPT = ROOT / "deploy" / "server" / "honeytrail-logs"


@pytest.fixture
def server(tmp_path):
    folder = tmp_path / "server"
    folder.mkdir()

    def remote(command):
        env = {**os.environ, "SSH_ORIGINAL_COMMAND": command, "HONEYTRAIL_LOG_DIR": str(folder)}
        result = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True)
        if result.returncode:
            raise RuntimeError(result.stderr.decode())
        return result.stdout

    return folder, remote


def test_pull_resumes_and_survives_rotation(server, tmp_path):
    folder, remote = server
    home, feed = tmp_path / "pc", tmp_path / "pc" / "feed.json"
    live = folder / "cowrie.json"

    live.write_bytes(b'{"n":1}\n{"n":2}\n{"half":')
    stamp = 1_767_225_600 + 3600  # 2026-01-01T01:00Z
    os.utime(live, (stamp, stamp))
    assert pull.pull(remote, home, feed) == {"2026-01-01": 16}

    # The line is finished, then midnight passes and Cowrie rotates the file.
    live.write_bytes(b'{"n":1}\n{"n":2}\n{"half":1}\n')
    live.rename(folder / "cowrie.json.2026-01-01")
    live.write_bytes(b'{"n":3}\n')
    os.utime(live, (stamp + 86400, stamp + 86400))
    assert pull.pull(remote, home, feed) == {"2026-01-01": 11, "2026-01-02": 8}
    assert pull.pull(remote, home, feed) == {}
    assert feed.read_bytes() == b'{"n":1}\n{"n":2}\n{"half":1}\n{"n":3}\n'


def test_long_logs_arrive_in_several_reads(tmp_path):
    log = b"".join(b'{"n":%d}\n' % n for n in range(500))

    def remote(command):
        if command == "list":
            return json.dumps({"2026-01-01": len(log)}).encode()
        offset = int(command.split()[2])
        return log[offset : offset + 1000]

    feed = tmp_path / "feed.json"
    assert pull.pull(remote, tmp_path, feed) == {"2026-01-01": len(log)}
    assert feed.read_bytes() == log


@pytest.mark.parametrize(
    "command",
    ["", "sh", "list; id", "read ../../etc/passwd 0", "read 2026-01-01 -5", "read 2026-01-01 0 x",
     "read 2026-01-01 0\nid"],
)  # fmt: skip
def test_server_script_refuses_everything_else(server, command):
    with pytest.raises(RuntimeError, match="are allowed"):
        server[1](command)


@pytest.mark.parametrize(
    "listing",
    [{"../../evil": 5}, {"2026-01-01/../x": 5}, {"2026-01-01": "5"}, {"2026-01-01": True}, [1],
     {f"2026-01-{i:02d}": 1 for i in range(99)}],
)  # fmt: skip
def test_client_rejects_a_hostile_server(tmp_path, listing):
    with pytest.raises(ValueError, match="unexpected answer"):
        pull.pull(lambda _: json.dumps(listing).encode(), tmp_path / "pc", tmp_path / "feed")
    assert not list(tmp_path.rglob("*evil*"))


@pytest.mark.parametrize("host", ["-oProxyCommand=calc", "a b", "", "x;y"])
def test_host_cannot_smuggle_ssh_options(host, tmp_path):
    key = tmp_path / "k"
    key.touch()
    with pytest.raises(ValueError, match="not valid"):
        pull.ssh_remote(host, "2200", str(key))
