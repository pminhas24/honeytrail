import functools
import http.server
import json
import re
import subprocess
import threading
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


class _Quiet(http.server.SimpleHTTPRequestHandler):
    stats: bytes | None = None

    def do_GET(self):
        if self.path == "/data/stats.json" and type(self).stats is not None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(type(self).stats)
        else:
            super().do_GET()

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    """Serve site/ on a free port. site(stats) replaces stats.json."""
    servers = []

    def serve(stats=None):
        handler = type("Handler", (_Quiet,), {})
        handler.stats = None if stats is None else json.dumps(stats).encode()
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), functools.partial(handler, directory=str(ROOT / "site"))
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/"

    yield serve
    for server in servers:
        server.shutdown()


COMPOSE = (ROOT / "stack" / "docker-compose.yml").read_text("utf-8")
IMAGE = re.search(r"image: (wazuh/wazuh-manager:\S+)", COMPOSE).group(1)
PYTHON = "/var/ossec/framework/python/bin/python3"


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)


@pytest.fixture(scope="module")
def engine():
    """A function that feeds log sequences to one throwaway rule engine."""
    name = f"honeytrail-rules-{uuid.uuid4().hex[:8]}"
    mounts = {"wazuh/rules": "rules", "stack/config/wazuh": "conf", "tests/engine": "engine"}
    volumes = [
        arg
        for source, target in mounts.items()
        for arg in ("-v", f"{ROOT / source}:/honeytrail/{target}:ro")
    ]
    started = docker(
        "run", "-d", "--name", name, "--network", "none", *volumes,
        "--entrypoint", "bash", IMAGE, "/honeytrail/engine/start-engine.sh",
    )  # fmt: skip
    assert started.returncode == 0, started.stderr
    try:
        for _ in range(120):
            if docker("exec", name, "test", "-S", "/var/ossec/queue/sockets/logtest").returncode:
                time.sleep(0.5)
            else:
                break
        logs = docker("logs", name)
        problems = [x for x in (logs.stdout + logs.stderr).splitlines() if re.search(
            r"(ERROR|CRITICAL|WARNING).*(rule|mitre|honeytrail)", x, re.I)]  # fmt: skip
        assert not problems, problems

        def feed(sequences, seconds=False, timed=False):
            result = docker(
                "exec", "-i", name, PYTHON, "/honeytrail/engine/logtest_driver.py",
                *(["timed"] if timed else []),
                input=json.dumps(sequences),
            )  # fmt: skip
            assert result.returncode == 0, result.stderr + docker("logs", name).stderr[-2000:]
            if timed:
                return json.loads(result.stdout)
            if seconds:
                return [[x["seconds"] for x in lines] for lines in json.loads(result.stdout)]
            return [
                [int(line["rule"]["id"]) if line["rule"] else None for line in lines]
                for lines in json.loads(result.stdout)
            ]

        yield feed
    finally:
        docker("rm", "-f", name)
